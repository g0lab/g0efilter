//nolint:testpackage // Need access to internal implementation details
package g0efilter

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func httpsHealth(t *testing.T) *runtimeHealth {
	t.Helper()

	health := &runtimeHealth{}
	health.applyOK(config{mode: "https", httpPort: "65080", httpsPort: "65443", dnsPort: "65053"}, "hash-1")

	return health
}

func TestHealthReportsTheListenersForTheActiveMode(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		mode  string
		ports []string
	}{
		"https":      {mode: "https", ports: []string{"65080", "65443"}},
		"dns":        {mode: "dns", ports: []string{"65053"}},
		"dns-strict": {mode: "dns-strict", ports: []string{"65053"}},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			health := &runtimeHealth{}
			health.applyOK(config{mode: tc.mode, httpPort: "65080", httpsPort: "65443", dnsPort: "65053"}, "hash-1")

			got := health.snapshot(time.Now())
			if !got.Ready {
				t.Fatalf("snapshot after a successful apply is not ready: %q", got.Reason)
			}

			if len(got.Ports) != len(tc.ports) {
				t.Fatalf("ports = %v, want %v", got.Ports, tc.ports)
			}

			for i, port := range tc.ports {
				if got.Ports[i] != port {
					t.Errorf("ports = %v, want %v", got.Ports, tc.ports)

					break
				}
			}
		})
	}
}

// Kubelet projects a ConfigMap asynchronously, so brief drift must not evict the pod from its Service.
func TestHealthStaysReadyWhileDriftIsWithinTheGracePeriod(t *testing.T) {
	t.Parallel()

	health := httpsHealth(t)
	start := time.Now()

	health.observe("hash-2", start)

	got := health.snapshot(start.Add(reloadGrace - time.Second))
	if !got.Ready {
		t.Fatalf("readiness failed inside the grace period: %q", got.Reason)
	}
}

func TestHealthFailsOnceDriftOutlastsTheGracePeriod(t *testing.T) {
	t.Parallel()

	health := httpsHealth(t)
	start := time.Now()

	health.observe("hash-2", start)

	got := health.snapshot(start.Add(reloadGrace + time.Second))
	if got.Ready {
		t.Fatal("readiness held while the mounted policy went unapplied past the grace period")
	}

	if got.Reason == "" {
		t.Error("an unready snapshot carries no reason")
	}
}

// The drift clock must start at the first observation, not restart on each tick.
func TestHealthDoesNotRestartTheDriftClockOnRepeatedObservations(t *testing.T) {
	t.Parallel()

	health := httpsHealth(t)
	start := time.Now()

	for offset := time.Duration(0); offset <= reloadGrace; offset += 5 * time.Second {
		health.observe("hash-2", start.Add(offset))
	}

	got := health.snapshot(start.Add(reloadGrace + time.Second))
	if got.Ready {
		t.Fatal("repeated observations reset the drift clock and hid a stuck reload")
	}
}

func TestHealthRecoversWhenTheMountedPolicyIsApplied(t *testing.T) {
	t.Parallel()

	health := httpsHealth(t)
	start := time.Now()

	health.observe("hash-2", start)
	health.applyFailed()
	health.applyOK(config{mode: "https", httpPort: "65080", httpsPort: "65443"}, "hash-2")

	got := health.snapshot(start.Add(2 * reloadGrace))
	if !got.Ready {
		t.Fatalf("readiness did not recover after the policy applied: %q", got.Reason)
	}
}

// A policy the agent rejected is more actionable than plain drift, so it is named.
func TestHealthNamesARejectedPolicy(t *testing.T) {
	t.Parallel()

	health := httpsHealth(t)
	start := time.Now()

	health.observe("hash-2", start)
	health.applyFailed()

	got := health.snapshot(start.Add(reloadGrace + time.Second))
	if got.Ready {
		t.Fatal("readiness held after the mounted policy was rejected")
	}

	if got.Reason != "the mounted policy was rejected; the previous one is still enforced" {
		t.Errorf("reason = %q, want the rejection wording", got.Reason)
	}
}

func TestHealthClearsDriftWhenTheHashMatchesAgain(t *testing.T) {
	t.Parallel()

	health := httpsHealth(t)
	start := time.Now()

	health.observe("hash-2", start)
	health.observe("hash-1", start.Add(time.Second))

	got := health.snapshot(start.Add(reloadGrace + time.Second))
	if !got.Ready {
		t.Fatalf("drift was not cleared when the mounted policy matched again: %q", got.Reason)
	}
}

func TestHealthIgnoresAnUnreadableHash(t *testing.T) {
	t.Parallel()

	health := httpsHealth(t)
	start := time.Now()

	health.observe("", start)

	got := health.snapshot(start.Add(reloadGrace + time.Second))
	if !got.Ready {
		t.Fatal("an unreadable policy hash was treated as drift")
	}
}

func TestHealthMethodsToleranceForANilReceiver(t *testing.T) {
	t.Parallel()

	var health *runtimeHealth

	health.applyOK(config{mode: "https"}, "hash-1")
	health.applyFailed()
	health.observe("hash-2", time.Now())
}

func portsConfig(http, https, dns string) config {
	return config{mode: "https", httpPort: http, httpsPort: https, dnsPort: dns}
}

// Host-network sidecars share the node's namespace, so the socket separates on their proxy ports.
func TestTheHealthSocketIsUniquePerSidecar(t *testing.T) {
	t.Parallel()

	first := healthSocketName(portsConfig("65080", "65443", "65053"))
	second := healthSocketName(portsConfig("65081", "65444", "65054"))

	if first == second {
		t.Errorf("two sidecars on different ports share the socket %q", first)
	}

	if first != healthSocketName(portsConfig("65080", "65443", "65053")) {
		t.Error("the socket name is not stable, so the healthcheck could not find the server")
	}

	if !strings.HasPrefix(first, healthSocketPrefix) {
		t.Errorf("socket %q does not carry the %q prefix", first, healthSocketPrefix)
	}
}

// A test binary shares one network namespace, so this is the collision host-network sidecars hit.
func TestTwoHealthServersCoexistInOneNetworkNamespace(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	tracked := &group{}

	for _, ports := range [][3]string{{"41080", "41443", "41053"}, {"41081", "41444", "41054"}} {
		cfg := portsConfig(ports[0], ports[1], ports[2])
		cfg.health = &runtimeHealth{}
		cfg.health.applyOK(cfg, "hash-1")

		err := startHealthServer(ctx, tracked, cfg, discardLogger())
		if err != nil {
			t.Fatalf("second sidecar could not bind its health socket: %v", err)
		}
	}

	cancel()

	if !tracked.wait(5 * time.Second) {
		t.Error("the health servers did not shut down")
	}
}

func TestASecondServerOnTheSamePortsIsRefused(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	tracked := &group{}
	cfg := portsConfig("41090", "41453", "41063")
	cfg.health = &runtimeHealth{}

	err := startHealthServer(ctx, tracked, cfg, discardLogger())
	if err != nil {
		t.Fatalf("the first server could not bind: %v", err)
	}

	// Identical ports clash for the proxies too, so failing loudly beats an ambiguous probe.
	err = startHealthServer(ctx, tracked, cfg, discardLogger())
	if err == nil {
		t.Error("a second server on identical ports bound the same socket")
	}

	cancel()
	tracked.wait(5 * time.Second)
}

// The probe is a separate process, so it derives the name from the same environment.
func TestTheHealthcheckReachesTheRunningServer(t *testing.T) {
	t.Setenv("HTTP_PORT", "41100")
	t.Setenv("HTTPS_PORT", "41463")
	t.Setenv("DNS_PORT", "41073")

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	tracked := &group{}
	cfg := portsConfig("41100", "41463", "41073")
	cfg.health = &runtimeHealth{}
	cfg.health.applyOK(cfg, "hash-1")

	err := startHealthServer(ctx, tracked, cfg, discardLogger())
	if err != nil {
		t.Fatalf("start the health server: %v", err)
	}

	var dialer net.Dialer

	snapshot, err := readHealth(ctx, &dialer, healthSocketName(loadConfig()))
	if err != nil {
		t.Fatalf("the healthcheck could not reach the server it should have found: %v", err)
	}

	if !snapshot.Ready {
		t.Errorf("snapshot is not ready: %q", snapshot.Reason)
	}

	cancel()
	tracked.wait(5 * time.Second)
}

// A policy that cannot be read at all is not the same as one that matches: the last
// rules stay in force, so readiness has to fail rather than hold indefinitely.
func TestHealthFailsWhenTheMountedPolicyStaysUnreadable(t *testing.T) {
	t.Parallel()

	health := httpsHealth(t)
	start := time.Now()

	health.readFailed(start)

	got := health.snapshot(start.Add(reloadGrace - time.Second))
	if !got.Ready {
		t.Fatalf("a single failed read evicted the pod inside the grace period: %q", got.Reason)
	}

	got = health.snapshot(start.Add(reloadGrace + time.Second))
	if got.Ready {
		t.Fatal("readiness held while the mounted policy stayed unreadable")
	}

	if !strings.Contains(got.Reason, "could not be read") {
		t.Errorf("reason = %q, want the unreadable policy named", got.Reason)
	}
}

// A read that recovers must clear the clock, or a transient failure would evict the pod later.
func TestHealthRecoversWhenThePolicyBecomesReadableAgain(t *testing.T) {
	t.Parallel()

	health := httpsHealth(t)
	start := time.Now()

	health.readFailed(start)
	health.observe("hash-1", start.Add(time.Second))

	got := health.snapshot(start.Add(2 * reloadGrace))
	if !got.Ready {
		t.Errorf("readiness stayed failed after the policy became readable again: %q", got.Reason)
	}
}

// tickHarness drives checkPolicyTick over a real policy file, so these tests cover
// the poll loop's wiring and not only the health methods it calls.
type tickHarness struct {
	health  *runtimeHealth
	path    string
	content []byte
	hash    string
	tick    func() string
}

func newTickHarness(t *testing.T) tickHarness {
	t.Helper()

	harness := tickHarness{
		path:    filepath.Join(t.TempDir(), "policy.yaml"),
		content: []byte("allowlist:\n  domains:\n    - 'example.com'\n"),
	}

	err := os.WriteFile(harness.path, harness.content, 0o600)
	if err != nil {
		t.Fatalf("write policy: %v", err)
	}

	harness.hash, err = fileSHA256Hex(harness.path)
	if err != nil {
		t.Fatalf("hash policy: %v", err)
	}

	harness.health = httpsHealth(t)
	harness.health.applyOK(config{mode: "https", httpPort: "65080", httpsPort: "65443"}, harness.hash)

	cfg := config{policyPath: harness.path, health: harness.health}
	reloadCh := make(chan policyUpdate, 1)

	harness.tick = func() string {
		return checkPolicyTick(context.Background(), cfg, discardLogger(), watched{policy: harness.hash}, reloadCh).policy
	}

	if got := harness.tick(); got != harness.hash {
		t.Fatalf("an unchanged policy moved the applied hash to %q", got)
	}

	if !harness.health.snapshot(time.Now().Add(2 * reloadGrace)).Ready {
		t.Fatal("readiness failed while the mounted policy was the applied one")
	}

	return harness
}

func (h tickHarness) remove(t *testing.T) {
	t.Helper()

	err := os.Remove(h.path)
	if err != nil {
		t.Fatalf("remove policy: %v", err)
	}
}

func TestCheckPolicyTickFailsReadinessWhenThePolicyGoesUnreadable(t *testing.T) {
	t.Parallel()

	harness := newTickHarness(t)
	harness.remove(t)

	if got := harness.tick(); got != harness.hash {
		t.Errorf("a failed read moved the applied hash to %q", got)
	}

	started := harness.health.driftSince
	if started.IsZero() {
		t.Fatal("a failed read did not start the drift clock")
	}

	if !harness.health.snapshot(started.Add(reloadGrace - time.Second)).Ready {
		t.Error("one failed read evicted the pod inside the grace period")
	}

	// A restarted clock would hold readiness open for another grace period on every tick.
	time.Sleep(time.Millisecond)
	harness.tick()

	if !harness.health.driftSince.Equal(started) {
		t.Errorf("repeated read failures restarted the drift clock: %s then %s",
			started, harness.health.driftSince)
	}

	got := harness.health.snapshot(started.Add(reloadGrace + time.Second))
	if got.Ready {
		t.Fatal("readiness held while the mounted policy stayed unreadable")
	}

	if !strings.Contains(got.Reason, "could not be read") {
		t.Errorf("reason = %q, want the unreadable policy named", got.Reason)
	}
}

// A transient failure must not evict the pod a grace period later.
func TestCheckPolicyTickRecoversWhenThePolicyReturns(t *testing.T) {
	t.Parallel()

	harness := newTickHarness(t)
	harness.remove(t)
	harness.tick()

	started := harness.health.driftSince

	// The content that returns is the content already applied, so recovery needs no reload.
	err := os.WriteFile(harness.path, harness.content, 0o600)
	if err != nil {
		t.Fatalf("restore policy: %v", err)
	}

	if got := harness.tick(); got != harness.hash {
		t.Errorf("the restored policy moved the applied hash to %q", got)
	}

	if got := harness.health.snapshot(started.Add(2 * reloadGrace)); !got.Ready {
		t.Errorf("readiness stayed failed after the policy became readable again: %q", got.Reason)
	}
}

// An approval relay reads this file rather than the abstract socket, which
// anything in the network namespace could reach or claim first.
func TestTheHealthSnapshotIsAlsoServedOnTheSocketFile(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	tracked := &group{}
	cfg := portsConfig("41110", "41473", "41083")
	cfg.healthSocketPath = filepath.Join(t.TempDir(), "health.sock")
	cfg.health = &runtimeHealth{}
	cfg.health.applyOK(cfg, "hash-1")
	cfg.health.applyGrants("grants-1")

	err := startHealthServer(ctx, tracked, cfg, discardLogger())
	if err != nil {
		t.Fatalf("start the health server: %v", err)
	}

	var dialer net.Dialer

	snapshot, err := readHealth(ctx, &dialer, cfg.healthSocketPath)
	if err != nil || snapshot.GrantsHash != "grants-1" {
		t.Fatalf("snapshot on the socket file = %+v, %v; want grants-1", snapshot, err)
	}

	info, err := os.Stat(cfg.healthSocketPath)
	if err != nil || info.Mode().Perm() != healthSocketMode {
		t.Errorf("socket file mode = %v (%v), want %v", info.Mode().Perm(), err, os.FileMode(healthSocketMode))
	}

	cancel()
	tracked.wait(5 * time.Second)
}

func TestAStaleHealthSocketIsReplacedButNothingElseIs(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	stale := filepath.Join(dir, "stale.sock")

	var lc net.ListenConfig

	ln, err := lc.Listen(t.Context(), "unix", stale)
	if err != nil {
		t.Fatal(err)
	}

	unix, _ := ln.(*net.UnixListener)
	unix.SetUnlinkOnClose(false)

	_ = ln.Close()

	replaced, err := listenHealthFile(t.Context(), stale)
	if err != nil {
		t.Fatalf("a socket left by an earlier run was not replaced: %v", err)
	}

	_ = replaced.Close()

	regular := filepath.Join(dir, "policy.yaml")

	err = os.WriteFile(regular, []byte("keep me\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = listenHealthFile(t.Context(), regular)
	if !errors.Is(err, errHealthSocketTaken) {
		t.Errorf("listening over a regular file = %v, want errHealthSocketTaken", err)
	}

	data, err := os.ReadFile(regular) //nolint:gosec // a file this test wrote
	if err != nil || string(data) != "keep me\n" {
		t.Error("the regular file at HEALTH_SOCKET_PATH was removed or changed")
	}
}

func TestARelativeHealthSocketPathIsRefused(t *testing.T) {
	t.Parallel()

	cfg := config{policyPath: policyFile(t, baselinePolicy), healthSocketPath: "run/health.sock", defaultAction: "deny"}

	_, err := normalizeConfig(cfg, discardLogger())
	if !errors.Is(err, errHealthSocketPath) {
		t.Errorf("normalizeConfig = %v, want errHealthSocketPath", err)
	}
}

// A tool that writes the grants file itself confirms it applied by running
// "g0efilter status" in the container, without sharing a socket.
func TestStatusPrintsTheGrantsFileInForce(t *testing.T) {
	t.Setenv("HTTP_PORT", "41120")
	t.Setenv("HTTPS_PORT", "41483")
	t.Setenv("DNS_PORT", "41093")

	var out bytes.Buffer

	handled, code := HandleStatus([]string{"g0efilter", "status"}, &out)
	if !handled || code != 1 || !strings.Contains(out.String(), `"ready":false`) {
		t.Fatalf("status with no agent = %v, %d, %q; want exit 1 and ready false", handled, code, out.String())
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	tracked := &group{}
	cfg := portsConfig("41120", "41483", "41093")
	cfg.health = &runtimeHealth{}
	cfg.health.applyOK(cfg, "hash-1")
	cfg.health.applyGrants("grants-1")

	err := startHealthServer(ctx, tracked, cfg, discardLogger())
	if err != nil {
		t.Fatalf("start the health server: %v", err)
	}

	out.Reset()

	_, code = HandleStatus([]string{"g0efilter", "status"}, &out)
	if code != 0 || !strings.Contains(out.String(), `"grantsHash":"grants-1"`) {
		t.Errorf("status = %d, %q; want exit 0 and grantsHash grants-1", code, out.String())
	}

	cancel()
	tracked.wait(5 * time.Second)
}

// A relay tells its workload a grant works once g0efilter reports its file, so
// that must wait until the proxies enforcing it answer.
func TestTheGrantsFileIsReportedOnlyOnceTheProxiesListen(t *testing.T) {
	t.Parallel()

	h := &runtimeHealth{}
	h.applyGrants("old")

	stopped := make(chan struct{})
	superseded, listening := make(chan struct{}), make(chan struct{})
	h.applyGrantsOnceListening("superseded", superseded, stopped)
	h.applyGrantsOnceListening("new", listening, stopped)

	if got := h.snapshot(time.Now()).GrantsHash; got != "" {
		t.Fatalf("grantsHash before the proxies listen = %q, want none", got)
	}

	close(listening)
	waitForGrantsHash(t, h, "new")

	close(superseded)
	h.applyGrantsOnceListening("latest", listening, stopped)

	if got := h.snapshot(time.Now()).GrantsHash; got != "latest" {
		t.Errorf("grantsHash with the proxies already listening = %q, want latest at once", got)
	}
}

func waitForGrantsHash(t *testing.T, h *runtimeHealth, want string) {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for h.snapshot(time.Now()).GrantsHash != want {
		if time.Now().After(deadline) {
			t.Fatalf("grantsHash = %q, want %q", h.snapshot(time.Now()).GrantsHash, want)
		}

		time.Sleep(time.Millisecond)
	}
}

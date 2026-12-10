package e2e_test

import (
	"net/http"
	"testing"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

const (
	// agentHTTPSPort and agentHTTPPort are the HTTPS_PORT and HTTP_PORT defaults.
	agentHTTPSPort    = "65443"
	agentHTTPPort     = "65080"
	unguardedHTTPPort = "65081"
	loopbackDNSPort   = "65055"
	// unlistedAddress is a documentation address no policy names.
	unlistedAddress = "192.0.2.1"
)

// TestPhase27ProxyPortGuards checks the proxies take only redirected traffic, never a host's
// sent straight to their ports or the workload's own loopback; phase 25 covers dns-strict.
func TestPhase27ProxyPortGuards(t *testing.T) {
	t.Parallel()

	mode := harness.ModeFromEnv(t)
	if mode == harness.FilterModeDNSStrict {
		t.Skip("phase 25 checks the dns-strict proxy's guard")
	}

	s := harness.StartStack(t, harness.BaselineConfig(t, mode))
	fx := harness.StartDNSFixture(t, s)
	agentIP := harness.IPOf(t, s.Agent)

	fx.WriteRecords(t, "guard.test @ A 192.0.2.10")

	if mode == harness.FilterModeDNS {
		t.Run("the DNS proxy refuses a query sent straight to its port", func(t *testing.T) {
			// The control: another host reaches an unguarded port in the agent's namespace.
			fx.ServeInAgent(t, s, unguardedPort)

			if ok, out := fx.Query(t, agentIP+":"+unguardedPort, "guard.test"); !ok {
				t.Fatalf("a query to an unguarded port in the agent's namespace went unanswered: %s", out)
			}

			if ok, out := fx.Query(t, agentIP+":"+agentDNSPort, "guard.test"); ok {
				t.Fatalf("the DNS proxy answered a query sent straight to its port: %s", out)
			}

			s.AssertAllowed(t, "https://probe.g0lab.com")
		})

		return
	}

	t.Run("the HTTP and HTTPS proxies refuse a connection sent straight to their ports", func(t *testing.T) {
		fx.ServeHTTPInAgent(t, s, unguardedPort, unguardedHTTPPort)

		if ok, out := fx.Dial(t, agentIP+":"+unguardedHTTPPort); !ok {
			t.Fatalf("a connection to an unguarded port in the agent's namespace did not open: %s", out)
		}

		for _, port := range []string{agentHTTPSPort, agentHTTPPort} {
			if ok, out := fx.Dial(t, agentIP+":"+port); ok {
				t.Errorf("the proxy on %s accepted a connection sent straight to it: %s", port, out)
			}
		}

		s.AssertAllowed(t, "https://probe.g0lab.com")
		s.AssertAllowed(t, "http://probe.g0lab.com")
	})

	t.Run("a service on the workload's loopback is reached directly, not through the proxies", func(t *testing.T) {
		// Another container in the pod: through the proxy it would be refused, as no policy names 127.0.0.1.
		fx.ServeHTTPInAgent(t, s, loopbackDNSPort, "80")

		if res := s.AssertReachable(t, "http://127.0.0.1/"); res.HTTPCode != http.StatusOK {
			t.Errorf("the loopback service answered %d, want 200: %s", res.HTTPCode, res.Output)
		}
	})

	t.Run("loopback traffic a NAT the agent does not own sends elsewhere still meets the policy", func(t *testing.T) {
		res := s.ExecAgent(t, "nft", "add table ip later_nat; "+
			"add chain ip later_nat nat { type nat hook output priority -99; }; "+
			"add rule ip later_nat nat ip daddr 127.0.0.5 dnat to "+unlistedAddress)
		if res.ExitCode != 0 {
			t.Fatalf("add the NAT rule: %s", res.Output)
		}

		t.Cleanup(func() { s.ExecAgent(t, "nft", "delete", "table", "ip", "later_nat") })

		// From the agent's own address: a loopback source can never leave the host.
		mark := s.AgentLogMark(t)
		s.AssertUnreachable(t, "https://127.0.0.5/", "--interface", agentIP)
		s.AssertIPVerdictSince(t, mark, "BLOCKED", unlistedAddress, 443, "TCP")
	})
}

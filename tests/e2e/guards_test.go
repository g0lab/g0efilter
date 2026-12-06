package e2e_test

import (
	"testing"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

const (
	// agentHTTPSPort and agentHTTPPort are the HTTPS_PORT and HTTP_PORT defaults.
	agentHTTPSPort    = "65443"
	agentHTTPPort     = "65080"
	unguardedHTTPPort = "65081"
)

// TestPhase27ProxyPortGuards sends traffic straight to the active proxies' ports from
// another host on the stack's network, which they must drop; phase 25 covers dns-strict.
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
}

package e2e_test

import (
	"testing"
	"time"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

const (
	// resolverBeyond is unrouted, so only the agent's redirect to its proxy can answer it.
	resolverBeyond = "192.0.2.53"
	// agentDNSPort is the DNS_PORT default, which the stack keeps.
	agentDNSPort  = "65053"
	unguardedPort = "65054"
	// ttlLapseTimeout covers the 60 s floor on a resolved entry's timeout, with margin.
	ttlLapseTimeout = 2 * time.Minute
)

// TestPhase25DNSStrictAnswers checks, against an upstream the suite controls, which answer
// records open dns-strict, and that the DNS proxy refuses a query sent straight to its port.
func TestPhase25DNSStrictAnswers(t *testing.T) {
	if mode := harness.ModeFromEnv(t); mode != harness.FilterModeDNSStrict {
		t.Skipf("answer integrity is dns-strict's, so this phase runs in that lane (got %s)", mode)
	}

	s := harness.StartStack(t, harness.DNSStrictConfig(t))
	fx := harness.StartDNSFixture(t, s)
	sinkIP := harness.IPOf(t, s.NotifySink)

	fx.WriteRecords(t,
		"offchain.strict.test @ A 192.0.2.80",
		"offchain.strict.test elsewhere.strict.test A "+fx.IP,
		"normal.strict.test @ A "+fx.IP,
		"chained.strict.test @ CNAME hop.strict.test",
		"chained.strict.test hop.strict.test CNAME end.strict.test",
		"chained.strict.test end.strict.test A "+sinkIP,
		"metadata.strict.test @ A 169.254.169.254",
		"loopback.strict.test @ A 127.0.0.1",
		"special.strict.test @ A 169.254.169.253",
	)

	s.WritePolicyAndWait(t, `---
runtime:
  mode: dns-strict
  dnsUpstreams:
    - '`+fx.Upstream()+`'
allowlist:
  ips:
    - '169.254.169.253'
  domains:
    - 'offchain.strict.test'
    - 'normal.strict.test'
    - 'chained.strict.test'
    - 'metadata.strict.test'
    - 'loopback.strict.test'
    - 'special.strict.test'
`)

	notOpened := func(t *testing.T, ip string) {
		t.Helper()

		for _, e := range s.NFTSetElements(t, "ip", "g0efilter_v4", "resolved_allow_v4") {
			if e.Value == ip {
				t.Fatalf("%s is in resolved_allow_v4", ip)
			}
		}
	}

	// Runs first: the fixture's own address must not be open yet.
	t.Run("a record off the query's chain opens nothing", func(t *testing.T) {
		s.AssertUDPDNSAnswer(t, resolverBeyond, "offchain.strict.test")
		s.WaitForNFTSetElement(t, "ip", "g0efilter_v4", "resolved_allow_v4", "192.0.2.80")
		notOpened(t, fx.IP)

		mark := s.AgentLogMark(t)

		s.AssertUnreachable(t, fx.URL())
		s.AssertIPVerdictSince(t, mark, "BLOCKED", fx.IP, 8080, "TCP")
	})

	t.Run("the queried name's own address opens, through the redirect", func(t *testing.T) {
		if got := s.AssertUDPDNSAnswer(t, resolverBeyond, "normal.strict.test"); got != fx.IP {
			t.Fatalf("normal.strict.test resolved to %s, want the fixture's %s", got, fx.IP)
		}

		s.WaitForNFTSetElement(t, "ip", "g0efilter_v4", "resolved_allow_v4", fx.IP)
		s.AssertReachable(t, fx.URL())
	})

	t.Run("the address at the end of a CNAME chain opens", func(t *testing.T) {
		if got := s.AssertUDPDNSAnswer(t, resolverBeyond, "chained.strict.test"); got != sinkIP {
			t.Fatalf("chained.strict.test resolved to %s, want the sink's %s", got, sinkIP)
		}

		s.WaitForNFTSetElement(t, "ip", "g0efilter_v4", "resolved_allow_v4", sinkIP)
		s.AssertReachable(t, "http://"+sinkIP+":8080/")
	})

	t.Run("loopback and link-local answers are refused", func(t *testing.T) {
		for _, refused := range []struct{ name, ip, reason string }{
			{"metadata.strict.test", "169.254.169.254", "link-local"},
			{"loopback.strict.test", "127.0.0.1", "loopback"},
		} {
			mark := s.AgentLogMark(t)

			s.AssertUDPDNSAnswer(t, resolverBeyond, refused.name)
			s.WaitForAgentEvent(t, mark, harness.EventMatcher{
				Event:  "dns.resolved_ip_refused",
				Fields: map[string]string{"qname": refused.name, "ip": refused.ip, "reason": refused.reason},
			}, 15*time.Second)
			notOpened(t, refused.ip)
		}

		mark := s.AgentLogMark(t)

		s.AssertUnreachable(t, "http://169.254.169.254/")
		s.AssertIPVerdictSince(t, mark, "BLOCKED", "169.254.169.254", 80, "TCP")
	})

	t.Run("an IP-allowlisted special-purpose answer opens", func(t *testing.T) {
		mark := s.AgentLogMark(t)

		s.AssertUDPDNSAnswer(t, resolverBeyond, "special.strict.test")
		s.WaitForNFTSetElement(t, "ip", "g0efilter_v4", "resolved_allow_v4", "169.254.169.253")
		s.AssertNoAgentEvent(t, mark, harness.EventMatcher{Event: "dns.resolved_ip_refused"}, 3*time.Second)
	})

	t.Run("the DNS proxy refuses a query sent straight to its port", func(t *testing.T) {
		agentIP := harness.IPOf(t, s.Agent)

		// The control: another host reaches an unguarded port in the agent's namespace.
		fx.ServeInAgent(t, s, unguardedPort)

		if ok, out := fx.Query(t, agentIP+":"+unguardedPort, "normal.strict.test"); !ok {
			t.Fatalf("a query to an unguarded port in the agent's namespace went unanswered: %s", out)
		}

		if ok, out := fx.Query(t, agentIP+":"+agentDNSPort, "normal.strict.test"); ok {
			t.Fatalf("the DNS proxy answered a query sent straight to its port: %s", out)
		}

		if got := s.AssertUDPDNSAnswer(t, resolverBeyond, "normal.strict.test"); got != fx.IP {
			t.Fatalf("workload DNS resolved normal.strict.test to %s, want %s", got, fx.IP)
		}
	})

	// The fixture answers with a 60 s TTL, the agent's floor, so this waits about a minute.
	t.Run("a resolved address closes once its TTL lapses", func(t *testing.T) {
		s.AssertUDPDNSAnswer(t, resolverBeyond, "normal.strict.test")
		s.WaitForNFTSetElement(t, "ip", "g0efilter_v4", "resolved_allow_v4", fx.IP)

		harness.Eventually(t, ttlLapseTimeout, 2*time.Second, func() (bool, string) {
			for _, e := range s.NFTSetElements(t, "ip", "g0efilter_v4", "resolved_allow_v4") {
				if e.Value == fx.IP {
					return false, fx.IP + " is still in resolved_allow_v4"
				}
			}

			return true, ""
		})

		mark := s.AgentLogMark(t)

		s.AssertUnreachable(t, fx.URL())
		s.AssertIPVerdictSince(t, mark, "BLOCKED", fx.IP, 8080, "TCP")
	})
}

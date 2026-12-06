package e2e_test

import (
	"slices"
	"testing"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

// TestPhase29DNSOverTCP resolves over TCP, which the proxy reads with its own framing
// and every other phase leaves to UDP.
func TestPhase29DNSOverTCP(t *testing.T) {
	t.Parallel()

	mode := harness.ModeFromEnv(t)
	s := harness.Shared(t, harness.BaselineConfig(t, mode))
	s.ResetPolicy(t)

	if mode == harness.FilterModeHTTPS {
		t.Run("TCP/53 egress follows the IP allowlist", func(t *testing.T) {
			if ok, addrs, out := s.TCPDNSAnswers(t, "1.1.1.1:53", "probe.g0lab.com"); !ok || len(addrs) == 0 {
				t.Fatalf("the allow-listed resolver gave no answer over TCP:\n%s", out)
			}

			mark := s.AgentLogMark(t)

			if ok, _, out := s.TCPDNSAnswers(t, "1.0.0.2:53", "probe.g0lab.com"); ok {
				t.Fatalf("a resolver the policy does not allow answered over TCP:\n%s", out)
			}

			s.AssertIPVerdictSince(t, mark, "BLOCKED", "1.0.0.2", 53, "TCP")
		})

		return
	}

	// resolverBeyond is unrouted, so only the redirect to the proxy can answer.
	server := resolverBeyond + ":53"

	t.Run("an allowed name is answered through the proxy", func(t *testing.T) {
		mark := s.AgentLogMark(t)

		ok, addrs, out := s.TCPDNSAnswers(t, server, "probe.g0lab.com")
		if !ok || len(addrs) == 0 || slices.Contains(addrs, "0.0.0.0") {
			t.Fatalf("no real answer over TCP for an allowed name:\n%s", out)
		}

		harness.Eventually(t, verdictWait, verdictPoll, func() (bool, string) {
			if s.CountVerdictsSince(t, mark, "probe.g0lab.com", "ALLOWED") == 0 {
				return false, "no ALLOWED decision for the TCP query"
			}

			return true, ""
		})

		if mode == harness.FilterModeDNSStrict {
			s.WaitForNFTSetElement(t, "ip", "g0efilter_v4", "resolved_allow_v4", addrs[0])
		}
	})

	t.Run("a denied name is sinkholed", func(t *testing.T) {
		mark := s.AgentLogMark(t)

		ok, addrs, out := s.TCPDNSAnswers(t, server, "denied.g0lab.com")
		if !ok || !slices.Equal(addrs, []string{"0.0.0.0"}) {
			t.Fatalf("a denied name was not sinkholed over TCP:\n%s", out)
		}

		harness.Eventually(t, verdictWait, verdictPoll, func() (bool, string) {
			if s.CountVerdictsSince(t, mark, "denied.g0lab.com", "BLOCKED") == 0 {
				return false, "no BLOCKED decision for the TCP query"
			}

			return true, ""
		})
	})
}

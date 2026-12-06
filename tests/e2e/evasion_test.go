package e2e_test

import (
	"testing"
	"time"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

// TestPhase28HTTPSEvasion tries two ways round https mode's name checks: another Host
// on a kept-alive connection, and HTTP/3, which runs over UDP the proxies never see.
func TestPhase28HTTPSEvasion(t *testing.T) {
	t.Parallel()

	mode := harness.ModeFromEnv(t)
	if mode != harness.FilterModeHTTPS {
		t.Skipf("these are https mode's name checks, so this phase runs in that lane (got %s)", mode)
	}

	s := harness.Shared(t, harness.BaselineConfig(t, mode))
	s.ResetPolicy(t)

	t.Run("a pipelined request naming a denied host is refused after the answers ahead of it", func(t *testing.T) {
		mark := s.AgentLogMark(t)

		// The allowed request ahead of the refused one must still be answered: a
		// server may drop that answer if the proxy half-closes before relaying it.
		statuses, out := s.PipelinedResponses(t, "probe.g0lab.com:80", "probe.g0lab.com", "denied.g0lab.com")
		if len(statuses) != 1 {
			t.Errorf("got %d responses, want only the allowed request's\n%s", len(statuses), out)
		}

		harness.Eventually(t, 15*time.Second, 500*time.Millisecond, func() (bool, string) {
			if s.CountVerdictsSince(t, mark, "http://denied.g0lab.com", "BLOCKED") == 0 {
				return false, "no BLOCKED decision for the pipelined request to denied.g0lab.com"
			}

			return true, ""
		})
	})

	t.Run("HTTP/3 to an allowed name's address is dropped", func(t *testing.T) {
		s.AssertAllowed(t, "https://probe.g0lab.com")

		address := s.AssertUDPDNSAnswer(t, "127.0.0.11", "probe.g0lab.com")
		mark := s.AgentLogMark(t)

		s.UDPProbe(t, address, 443)
		s.AssertIPVerdictSince(t, mark, "BLOCKED", address, 443, "UDP")
	})
}

package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

// TestPhase28HTTPSEvasion tries ways round https mode's name checks: another Host, or a
// host since removed, on an open connection, and HTTP/3 over UDP the proxies never see.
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

	t.Run("an open connection's next request is blocked once its host leaves the allowlist", func(t *testing.T) {
		assertKeepAliveEnds(t, s, strings.Replace(harness.BaselinePolicy, "probe.g0lab.com", "elsewhere.g0lab.com", 1),
			harness.EventMatcher{Event: "http.blocked"})
	})

	t.Run("an open connection takes no request once another policy replaced its proxy", func(t *testing.T) {
		assertKeepAliveEnds(t, s, "allowlist:\n  domains:\n    - 'elsewhere.g0lab.com'\n",
			harness.EventMatcher{Event: "http.policy_replaced"})
	})
}

// assertKeepAliveEnds holds one connection open while policy, which no longer allows its
// host, is applied, then sends a second request on it, which must end as the event says.
func assertKeepAliveEnds(t *testing.T, s *harness.Stack, policy string, ending harness.EventMatcher) {
	t.Helper()

	s.ResetPolicy(t)

	const answers = `grep -c '^HTTP/1.1 ' /tmp/keepalive.out || true`

	res := s.ExecTester(t, "sh", "-c", `rm -f /tmp/keepalive.*
request() { printf 'GET / HTTP/1.1\r\nHost: probe.g0lab.com\r\n\r\n'; }
(request; while [ ! -e /tmp/keepalive.next ]; do sleep 0.2; done; request; sleep 5) |
  nc -w 60 probe.g0lab.com 80 >/tmp/keepalive.out 2>&1 &`)
	if res.ExitCode != 0 {
		t.Fatalf("open the connection: exit %d: %s", res.ExitCode, res.Output)
	}

	harness.Eventually(t, 15*time.Second, 500*time.Millisecond, func() (bool, string) {
		out := strings.TrimSpace(s.ExecTester(t, "sh", "-c", answers).Output)

		return out == "1", "the first request got " + out + " answers, want 1"
	})

	s.WritePolicyAndWait(t, policy)
	mark := s.AgentLogMark(t)
	s.ExecTester(t, "touch", "/tmp/keepalive.next")

	s.WaitForAgentEvent(t, mark, ending, 15*time.Second)

	if out := strings.TrimSpace(s.ExecTester(t, "sh", "-c", answers).Output); out != "1" {
		t.Errorf("the open connection got %s answers, want only the first request's", out)
	}
}

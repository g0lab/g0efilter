package e2e_test

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

func TestSharedBehaviour(t *testing.T) {
	mode := harness.ModeFromEnv(t)
	stack := harness.Shared(t, harness.BaselineConfig(t, mode))

	t.Run("Phase01Baseline", func(t *testing.T) { phase01Baseline(t, stack, mode) })
	t.Run("Phase02IPv6Egress", func(t *testing.T) { phase02IPv6Egress(t, stack, mode) })
	t.Run("Phase03LiveApproval", func(t *testing.T) { phase03LiveApproval(t, stack, mode) })
	t.Run("Phase04IPv6Allowlist", func(t *testing.T) { phase04IPv6Allowlist(t, stack, mode) })
	t.Run("Phase05OTLPExport", func(t *testing.T) { phase05OTLPExport(t, stack) })
	t.Run("Phase06Regex", func(t *testing.T) { phase06Regex(t, stack) })
	t.Run("Phase07DefaultAllow", func(t *testing.T) { phase07DefaultAllow(t, stack) })
}

func phase01Baseline(t *testing.T, s *harness.Stack, mode harness.FilterMode) {
	s.ResetPolicy(t)

	s.AssertAllowed(t, "https://probe.g0lab.com")
	s.AssertAllowed(t, "http://probe.g0lab.com")

	if mode != harness.FilterModeDNS {
		s.AssertAllowed(t, "https://1.1.1.1")
		s.AssertAllowed(t, "http://1.1.1.1")
	} else {
		t.Log("skipping IP tests in DNS mode (IPs bypass DNS filtering)")
	}

	mark := s.AgentLogMark(t)

	s.AssertBlocked(t, "https://denied.g0lab.com")
	s.AssertBlocked(t, "http://denied.g0lab.com")

	t.Run("blocks log at WARN and are alert-flagged", func(t *testing.T) {
		alert := true

		event := s.WaitForAgentEvent(t, mark, harness.EventMatcher{
			Event:  "*",
			Action: "BLOCKED",
			Alert:  &alert,
		}, 15*time.Second)

		if event.Level != "WRN" {
			t.Errorf("blocked decision logged at %s, want WRN: %s", event.Level, event.Raw)
		}

		if !strings.Contains(event.Event, ".blocked") {
			t.Errorf("unexpected event name %q for a block: %s", event.Event, event.Raw)
		}
	})

	t.Run("DECISION_LOG_FILE records decisions as JSON Lines", func(t *testing.T) {
		record := s.WaitForDecisionRecord(t, func(record map[string]any) bool {
			return record["action"] == "BLOCKED" && strings.Contains(fmt.Sprint(record), "denied.g0lab.com")
		}, 15*time.Second)

		for _, key := range []string{"time", "level", "event"} {
			if _, ok := record[key]; !ok {
				t.Errorf("decision record has no %q: %v", key, record)
			}
		}
	})

	if mode == harness.FilterModeHTTPS {
		s.AssertBlocked(t, "https://1.0.0.1")
		s.AssertBlocked(t, "http://1.0.0.1")

		t.Run("UDP/53 egress follows the IP allowlist", func(t *testing.T) {
			// https mode does not intercept DNS, so UDP/53 is gated purely on
			// destination IP: a real round-trip to the allow-listed resolver and
			// nothing at all to a blocked one.
			mark := s.AgentLogMark(t)

			s.AssertUDPDNSAnswer(t, "1.1.1.1", "probe.g0lab.com")
			s.AssertIPVerdictSince(t, mark, "ALLOWED", "1.1.1.1", 53, "UDP")

			s.AssertUDPDNSUnreachable(t, "1.0.0.2", "probe.g0lab.com")
			s.AssertIPVerdictSince(t, mark, "BLOCKED", "1.0.0.2", 53, "UDP")
		})
	}
}

func phase02IPv6Egress(t *testing.T, s *harness.Stack, mode harness.FilterMode) {
	if mode != harness.FilterModeHTTPS {
		t.Skipf("IPv6 egress phase runs in https mode only (got %s)", mode)
	}

	s.ResetPolicy(t)

	s.AssertNFTContains(t, "ip6", "g0efilter_v6", "policy drop", "ip6 filter table loaded with policy drop")
	s.AssertNFTContains(t, "ip6", "g0efilter_v6", "allow_daddr_v6", "allow_daddr_v6 set present")
	s.AssertNFTTableExists(t, "g0efilter_nat_v6")

	route := s.ExecTester(t, "sh", "-lc", "ip -6 route 2>/dev/null | grep '^default'")
	if route.ExitCode != 0 {
		t.Skip("no IPv6 default route; nftables structure was verified but egress enforcement cannot be exercised")
	}

	s.AssertBlocked(t, "https://denied.g0lab.com", "-6")
}

func phase04IPv6Allowlist(t *testing.T, s *harness.Stack, mode harness.FilterMode) {
	if mode != harness.FilterModeHTTPS {
		t.Skipf("IPv6 allowlist phase runs in https mode only (got %s)", mode)
	}

	const v6 = "2606:4700:4700::1111"

	s.WritePolicyAndWait(t, `---
allowlist:
  ips:
    - '1.1.1.1'
    - '`+v6+`'
  domains:
    - 'probe.g0lab.com'
`)

	s.AssertNFTContains(t, "ip6", "g0efilter_v6", v6, "allow-listed address in allow_daddr_v6")
	s.AssertNFTTableExists(t, "g0efilter_nat_v6")
	s.AssertNFTContains(t, "ip6", "g0efilter_v6", "icmpv6 type echo-request", "v6 filter has icmpv6 echo-request")
	s.AssertNFTContains(t, "ip6", "g0efilter_v6", "ip6 daddr @allow_daddr_v6", "v6 filter has the allow rule")

	// GitHub-hosted runners have no IPv6 egress, so only assert connectivity where
	// a default route exists.
	route := s.ExecTester(t, "sh", "-lc", "ip -6 route 2>/dev/null | grep '^default'")
	if route.ExitCode != 0 {
		t.Log("no IPv6 default route in the tester container; skipping the curl -6 check")

		return
	}

	s.AssertReachable(t, "https://["+v6+"]", "-6")
}

func phase05OTLPExport(t *testing.T, s *harness.Stack) {
	s.ResetPolicy(t)

	mark := s.OTLPLogMark(t)

	s.AssertBlocked(t, "https://denied.g0lab.com")

	record := s.WaitForOTLPRecord(t, mark, func(r harness.OTLPRecord) bool {
		return r.Attributes["g0efilter.action"] == "BLOCKED" && r.Mentions("denied.g0lab.com")
	}, 20*time.Second)

	if !strings.HasSuffix(record.Body, ".blocked") {
		t.Errorf("exported record body = %q, want the blocked event name", record.Body)
	}
}

func phase06Regex(t *testing.T, s *harness.Stack) {
	t.Run("anchored regex", func(t *testing.T) {
		s.WritePolicyAndWait(t, `allowlist:
  domains:
    - '/^(www\.)?probe\.g0lab\.com$/'`)

		s.AssertAllowed(t, "https://probe.g0lab.com")
		s.AssertAllowed(t, "https://www.probe.g0lab.com")
		s.AssertBlocked(t, "https://api.probe.g0lab.com")
		s.AssertBlocked(t, "https://denied.g0lab.com")
	})

	t.Run("mid-name wildcard", func(t *testing.T) {
		s.WritePolicyAndWait(t, `allowlist:
  domains:
    - 'www.*.com'`)

		s.AssertAllowed(t, "https://www.probe.g0lab.com")
		s.AssertBlocked(t, "https://probe.g0lab.com")
		s.AssertBlocked(t, "https://api.probe.g0lab.com")
	})
}

func phase07DefaultAllow(t *testing.T, s *harness.Stack) {
	s.WritePolicyAndWait(t, `default_action: 'allow'
allowlist:
  domains:
    - 'api.probe.g0lab.com'
denylist:
  ips:
    - '1.0.0.1'
  domains:
    - 'probe.g0lab.com'
    - '*.probe.g0lab.com'
    - 'denied.g0lab.com'
    - '*.denied.g0lab.com'`)

	s.AssertAllowed(t, "https://unlisted.g0lab.com")

	s.AssertBlocked(t, "https://denied.g0lab.com")
	s.AssertBlocked(t, "http://denied.g0lab.com")
	s.AssertBlocked(t, "https://probe.g0lab.com")

	s.AssertAllowed(t, "https://api.probe.g0lab.com")

	s.AssertBlocked(t, "https://1.0.0.1")
}

// grantLifetime leaves room to apply the grant and fetch through it before it
// lapses, while keeping the wait for the lapse short.
const grantLifetime = 45 * time.Second

// retryWindow is how soon a refused client may try once more, so a host approved
// and applied with SIGHUP must be in force by then.
const retryWindow = 10 * time.Second

func phase03LiveApproval(t *testing.T, s *harness.Stack, mode harness.FilterMode) {
	const approved = "https://denied.g0lab.com"

	// Port-constrained domain entries load only in dns-strict.
	entry := "denied.g0lab.com"
	if mode == harness.FilterModeDNSStrict {
		entry = "tcp/denied.g0lab.com:443"
	}

	listen := harness.EventMatcher{Event: "https.filter_listen"}
	if mode != harness.FilterModeHTTPS {
		listen = harness.EventMatcher{Event: "dns.listen"}
	}

	assertNoRefusalSince := func(t *testing.T, mark harness.LogMark) {
		t.Helper()

		if n := s.CountVerdictsSince(t, mark, approved, "BLOCKED"); n != 0 {
			t.Errorf("%s was refused %d times after it was allowed", approved, n)
		}

		if n := s.AgentEventCountSince(t, mark, listen); n != 0 {
			t.Errorf("the filter restarted %d times to allow a host; it must apply in place", n)
		}
	}

	s.ResetPolicy(t)
	s.AssertBlocked(t, approved)

	t.Run("an approved host is allowed on the next try", func(t *testing.T) {
		mark := s.AgentLogMark(t)
		s.WritePolicy(t, harness.BaselinePolicy+"    - '"+entry+"'\n")
		s.ReloadPolicy(t)

		s.WaitForAgentEvent(t, mark, harness.EventMatcher{Event: "policy.reload_requested"}, retryWindow)
		s.WaitForAgentEvent(t, mark, harness.EventMatcher{
			Event: "policy.applied", Fields: map[string]string{"in_place": "true"},
		}, retryWindow)

		s.AssertAllowed(t, approved)
		s.AssertAllowed(t, "https://probe.g0lab.com")
		assertNoRefusalSince(t, mark)
	})

	t.Run("a revoked host is blocked again", func(t *testing.T) {
		mark := s.AgentLogMark(t)
		s.WritePolicy(t, harness.BaselinePolicy)
		s.ReloadPolicy(t)

		// dns-strict rebuilds to clear the addresses the host resolved.
		inPlace := strconv.FormatBool(mode != harness.FilterModeDNSStrict)
		s.WaitForAgentEvent(t, mark, harness.EventMatcher{
			Event: "policy.applied", Fields: map[string]string{"in_place": inPlace},
		}, retryWindow)

		s.AssertBlocked(t, approved)
		s.AssertAllowed(t, "https://probe.g0lab.com")
	})

	mark := s.AgentLogMark(t)
	expires := time.Now().Add(grantLifetime).UTC().Format(time.RFC3339)

	t.Run("a grant applies in place", func(t *testing.T) {
		s.WritePolicyAndWait(t, harness.BaselinePolicy+"grants:\n  - entry: '"+entry+"'\n    expires: '"+expires+"'\n")

		s.WaitForAgentEvent(t, mark, harness.EventMatcher{
			Event: "policy.applied", Fields: map[string]string{"in_place": "true"},
		}, 15*time.Second)
		s.WaitForAgentEvent(t, mark, harness.EventMatcher{
			Event: "policy.grant_added", Action: "POLICY", Fields: map[string]string{"entry": entry},
		}, 15*time.Second)

		s.AssertAllowed(t, approved)
		s.AssertAllowed(t, "https://probe.g0lab.com")
		assertNoRefusalSince(t, mark)
	})

	t.Run("the grant lapses without a policy change", func(t *testing.T) {
		s.WaitForAgentEvent(t, mark, harness.EventMatcher{
			Event: "policy.grant_expired", Action: "POLICY", Fields: map[string]string{"entry": entry},
		}, grantLifetime+15*time.Second)

		s.AssertBlocked(t, approved)
		s.AssertAllowed(t, "https://probe.g0lab.com")

		s.WaitForDecisionRecord(t, func(r map[string]any) bool {
			return r["action"] == "POLICY" && r["event"] == "policy.grant_expired" && r["entry"] == entry
		}, 15*time.Second)
	})
}

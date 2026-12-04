package e2e_test

import (
	"regexp"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

var validUntilLine = regexp.MustCompile(`(?m)^validUntil: ['"]?([0-9T:Z+-]+)['"]?$`)

// TestPhase24GrantRequests runs an agent's path: it asks the relay, an administrator
// decides, and the relay, reaching the approver by name through the filter, writes the grant.
func TestPhase24GrantRequests(t *testing.T) {
	mode := harness.ModeFromEnv(t)
	if mode != harness.FilterModeDNSStrict {
		t.Skip("relay grants are tcp/host:port entries, which only dns-strict enforces")
	}

	cfg := harness.BaselineConfig(t, mode)
	cfg.GrantsPath = harness.GrantsPathInAgent
	cfg.HealthSocket = true

	s := harness.StartStack(t, cfg)
	g := harness.StartGrants(t, s)

	const (
		target = "https://denied.g0lab.com"
		entry  = "tcp/denied.g0lab.com:443"
	)

	listen := harness.EventMatcher{Event: "dns.listen"}

	s.AssertBlocked(t, target)

	var grantID string

	t.Run("an approved request is in force before the workload is told", func(t *testing.T) {
		mark := s.AgentLogMark(t)

		req := g.Request(t, "denied.g0lab.com", "e2e: fetch the release notes")
		if req.Status != "pending" {
			t.Fatalf("new request = %+v, want pending", req)
		}

		g.Approve(t, req.ID, 2)

		st := g.Status(t, req.ID, 30*time.Second)
		if st.Status != "approved" || !st.InForce || st.GrantID == "" {
			t.Fatalf("status after approval = %+v, want approved and in force", st)
		}

		grantID = st.GrantID

		// The set the grant came from lasts five minutes; the file must lapse with it.
		assertValidUntilWithinTheSet(t, g.GrantsFile(t))

		s.WaitForAgentEvent(t, mark, harness.EventMatcher{
			Event: "policy.grant_added", Action: "POLICY", Fields: map[string]string{"entry": entry},
		}, 5*time.Second)

		s.AssertAllowed(t, target)
		s.AssertAllowed(t, "https://probe.g0lab.com")

		if n := s.CountVerdictsSince(t, mark, target, "BLOCKED"); n != 0 {
			t.Errorf("%s was refused %d times after the relay reported it in force", target, n)
		}

		if n := s.AgentEventCountSince(t, mark, listen); n != 0 {
			t.Errorf("the filter restarted %d times for a grant; it must apply in place", n)
		}
	})

	t.Run("a revoked grant is withdrawn without waiting for it to lapse", func(t *testing.T) {
		if grantID == "" {
			t.Skip("no grant to revoke")
		}

		mark := s.AgentLogMark(t)
		g.Revoke(t, grantID)

		s.WaitForAgentEvent(t, mark, harness.EventMatcher{
			Event: "policy.grant_removed", Action: "POLICY", Fields: map[string]string{"entry": entry},
		}, 45*time.Second)

		s.AssertBlocked(t, target)
		s.AssertAllowed(t, "https://probe.g0lab.com")
	})

	t.Run("a denied request grants nothing", func(t *testing.T) {
		mark := s.AgentLogMark(t)

		req := g.Request(t, "unlisted.g0lab.com", "e2e: not needed")
		g.Deny(t, req.ID, "use the mirror")

		st := g.Status(t, req.ID, 10*time.Second)
		if st.Status != "denied" || st.InForce || st.Message != "use the mirror" {
			t.Fatalf("status after denial = %+v, want denied with the note", st)
		}

		s.AssertBlocked(t, "https://unlisted.g0lab.com")

		if n := s.AgentEventCountSince(t, mark, harness.EventMatcher{Event: "policy.grant_added"}); n != 0 {
			t.Errorf("a denial added %d grants", n)
		}
	})

	// A crashed relay rewrites nothing, so the agent must drop what it last wrote
	// once its validUntil passes, though each grant's own expiry is later.
	t.Run("grants a stopped relay no longer refreshes lapse at their validUntil", func(t *testing.T) {
		g.StopRelay(t)

		mark := s.AgentLogMark(t)
		now := time.Now().UTC()
		validUntil := now.Add(20 * time.Second).Format(time.RFC3339)
		g.WriteGrantsFile(t, "grants:\n  - entry: '"+entry+"'\n    expires: '"+
			now.Add(time.Hour).Format(time.RFC3339)+"'\nvalidUntil: '"+validUntil+"'\n")

		s.WaitForAgentEvent(t, mark, harness.EventMatcher{
			Event: "policy.grant_added", Action: "POLICY", Fields: map[string]string{"entry": entry},
		}, 10*time.Second)
		s.AssertAllowed(t, target)

		s.WaitForAgentEvent(t, mark, harness.EventMatcher{
			Event: "policy.grant_expired", Action: "POLICY",
			Fields: map[string]string{"entry": entry, "valid_until": validUntil},
		}, 45*time.Second)

		s.AssertBlocked(t, target)
		s.AssertAllowed(t, "https://probe.g0lab.com")

		if n := s.AgentEventCountSince(t, mark, listen); n != 0 {
			t.Errorf("the filter restarted %d times for a lapse; it must apply in place", n)
		}
	})
}

func assertValidUntilWithinTheSet(t *testing.T, file string) {
	t.Helper()

	m := validUntilLine.FindStringSubmatch(file)
	if m == nil {
		t.Errorf("the relay's grants file has no validUntil:\n%s", file)

		return
	}

	until, err := time.Parse(time.RFC3339, m[1])
	if err != nil || !until.After(time.Now()) || until.After(time.Now().Add(5*time.Minute+30*time.Second)) {
		t.Errorf("validUntil %q (%v), want within the grant set's five minutes", m[1], err)
	}
}

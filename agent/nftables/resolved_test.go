//nolint:testpackage // Need access to internal implementation details
package nftables

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/agent/policy"
)

func TestClampTTL(t *testing.T) {
	t.Parallel()

	tests := []struct {
		in   time.Duration
		want time.Duration
	}{
		{0, minResolvedTTL},                  // no TTL -> floor
		{5 * time.Second, minResolvedTTL},    // short CDN TTL -> floor
		{10 * time.Minute, 10 * time.Minute}, // sane TTL passes through
		{7 * 24 * time.Hour, maxResolvedTTL}, // absurd TTL -> cap
	}

	for _, tt := range tests {
		if got := clampTTL(tt.in); got != tt.want {
			t.Errorf("clampTTL(%v) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

func TestGenerateRulesetDNSStrict(t *testing.T) {
	t.Parallel()

	ruleset := GenerateRuleset(RulesetConfig{
		AllowV4:   []string{"1.1.1.1"},
		HTTPSPort: 8443,
		HTTPPort:  8080,
		DNSPort:   53,
		Mode:      "dns-strict",
	})

	for _, want := range []string{
		"policy drop;",
		"set resolved_allow_v4",
		"set resolved_allow_v6",
		"flags timeout",
		"ip daddr @resolved_allow_v4 accept",
		"ip6 daddr @resolved_allow_v6 accept",
		"ip daddr @allow_daddr_v4 accept",
		`log prefix "blocked" group 0`,
		"redirect to :53", // DNS NAT redirect still present
	} {
		if !strings.Contains(ruleset, want) {
			t.Errorf("dns-strict ruleset missing %q", want)
		}
	}

	// Only the listener guard's input chain accepts by default; it filters no egress.
	for line := range strings.SplitSeq(ruleset, "\n") {
		if strings.Contains(line, "policy accept;") && !strings.Contains(line, "hook input") {
			t.Errorf("dns-strict egress chain is policy accept: %s", line)
		}
	}
}

func TestGenerateRulesetDNSStrictDefaultAllowDegrades(t *testing.T) {
	t.Parallel()

	ruleset := GenerateRuleset(RulesetConfig{
		DenyV4:       []string{"203.0.113.7"},
		HTTPSPort:    8443,
		HTTPPort:     8080,
		DNSPort:      53,
		Mode:         "dns-strict",
		DefaultAllow: true,
	})

	if strings.Contains(ruleset, "resolved_allow") {
		t.Error("default-allow must not include strict resolved sets")
	}

	if !strings.Contains(ruleset, "policy accept;") {
		t.Error("default-allow dns-strict must degrade to accept chains")
	}

	if !strings.Contains(ruleset, "ip daddr @deny_daddr_v4 drop") {
		t.Error("denylist enforcement must remain in degraded mode")
	}
}

func TestAGrantCutsTheResolvedTimeoutShortEvenBelowTheFloor(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)

	tests := map[string]struct {
		ttl   time.Duration
		until time.Time
		want  time.Duration
	}{
		"no grant keeps the clamped TTL":        {10 * time.Minute, time.Time{}, 10 * time.Minute},
		"a grant lapsing sooner wins":           {10 * time.Minute, now.Add(2 * time.Minute), 2 * time.Minute},
		"a grant lapsing within the floor wins": {0, now.Add(5 * time.Second), 5 * time.Second},
		"a grant lapsing later leaves the TTL":  {10 * time.Minute, now.Add(time.Hour), 10 * time.Minute},
		"a lapsed grant leaves nothing to open": {10 * time.Minute, now.Add(-time.Second), -time.Second},
	}

	for name, tt := range tests {
		if got := resolvedTimeout(tt.ttl, tt.until, now); got != tt.want {
			t.Errorf("%s: resolvedTimeout = %v, want %v", name, got, tt.want)
		}
	}
}

// The kernel reads a zero timeout as "never expires", so a grant with under a
// second left must add nothing; no kernel is needed to see it was skipped.
func TestAddResolvedIPsAddsNothingForAGrantThatHasAllButLapsed(t *testing.T) {
	t.Parallel()

	for _, until := range []time.Time{time.Now().Add(-time.Minute), time.Now().Add(500 * time.Millisecond)} {
		err := AddResolvedIPs(t.Context(), []string{"192.0.2.30"}, time.Minute, nil, until)
		if err != nil {
			t.Errorf("until %v: AddResolvedIPs = %v, want nil without touching the kernel", until, err)
		}
	}
}

// Untrusted DNS input is rejected before any netlink traffic, each problem once.
//
//nolint:paralleltest // t.Setenv rules out parallel subtests
func TestAddResolvedIPsRejectsUntrustedInput(t *testing.T) {
	t.Setenv("BRIDGE_INTERFACES", "br0")

	tests := []struct {
		name  string
		ips   []string
		rules []policy.DomainRule
		want  string
	}{
		{"not an address", []string{"not-an-ip"}, nil, `invalid resolved IP: "not-an-ip"`},
		{"unknown protocol", []string{"1.2.3.4"}, []policy.DomainRule{{Proto: "sctp", Port: 443}}, "sctp"},
		{"port out of range", []string{"1.2.3.4"}, []policy.DomainRule{{Proto: "tcp", Port: 70000}}, "70000"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := AddResolvedIPs(t.Context(), tt.ips, time.Minute, tt.rules, time.Time{})
			if err == nil {
				t.Fatal("AddResolvedIPs accepted untrusted input")
			}

			if got := strings.Count(err.Error(), tt.want); got != 1 {
				t.Errorf("%q reported %d times, want 1:\n%v", tt.want, got, err)
			}
		})
	}
}

// Lapsed records are swept once the map has doubled, and live ones are kept.
//
//nolint:paralleltest // resolvedUntil is the process's single nftables state
func TestPruneResolvedDropsOnlyLapsedRecords(t *testing.T) {
	t.Cleanup(forgetResolved)
	forgetResolved()

	now := time.Now()

	for i := range resolvedPruneMin {
		until := now.Add(-time.Second)
		if i%4 == 0 {
			until = now.Add(time.Minute)
		}

		resolvedUntil[strconv.Itoa(i)] = until
	}

	pruneResolved(now)

	if got, want := len(resolvedUntil), resolvedPruneMin/4; got != want {
		t.Fatalf("kept %d records, want the %d live ones", got, want)
	}

	if resolvedPruneAt != resolvedPruneMin {
		t.Errorf("next prune at %d, want the floor %d", resolvedPruneAt, resolvedPruneMin)
	}

	resolvedUntil["lapsed"] = now.Add(-time.Second)
	pruneResolved(now)

	if _, ok := resolvedUntil["lapsed"]; !ok {
		t.Error("swept before the map doubled")
	}
}

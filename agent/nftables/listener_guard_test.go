//nolint:testpackage // Need access to internal implementation details
package nftables

import (
	"strings"
	"testing"
)

// hostTable is the text of the host table header opens, up to its closing brace.
func hostTable(t *testing.T, ruleset, header string) string {
	t.Helper()

	start := strings.Index(ruleset, header)
	if start < 0 {
		t.Fatalf("no %q in ruleset", header)
	}

	end := strings.Index(ruleset[start:], "\n}\n")
	if end < 0 {
		t.Fatalf("%q is not closed", header)
	}

	return ruleset[start : start+end]
}

// Every ruleset guards the active proxies' ports, once per family, whatever the
// stance, and audit leaves the guard enforcing.
func TestEveryRulesetGuardsTheActiveProxyPorts(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		cfg   RulesetConfig
		drops []string
		open  []string
	}{
		{
			"https",
			RulesetConfig{Mode: "https"},
			[]string{"tcp dport 18080 drop", "tcp dport 18443 drop"},
			[]string{"dport 65053"},
		},
		{
			"dns",
			RulesetConfig{Mode: "dns"},
			[]string{"udp dport 65053 drop", "tcp dport 65053 drop"},
			[]string{"dport 18443"},
		},
		{"dns-strict", RulesetConfig{Mode: "dns-strict"}, []string{"udp dport 65053 drop", "tcp dport 65053 drop"}, nil},
		{"default-allow", RulesetConfig{Mode: "dns-strict", DefaultAllow: true}, []string{"udp dport 65053 drop"}, nil},
		{"audit", RulesetConfig{Mode: "https", Audit: true}, []string{"tcp dport 18443 drop"}, nil},
		{"bridge", RulesetConfig{Mode: "dns", BridgeInterfaces: []string{"docker0"}}, []string{"udp dport 65053 drop"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.cfg.HTTPPort, tc.cfg.HTTPSPort, tc.cfg.DNSPort = 18080, 18443, 65053
			ruleset := GenerateRuleset(tc.cfg)

			if got := strings.Count(ruleset, "chain listener_guard {"); got != 2 {
				t.Fatalf("%d listener guards, want one per family", got)
			}

			for _, header := range []string{"table ip g0efilter_v4 {", "table ip6 g0efilter_v6 {"} {
				_, guard, found := strings.Cut(hostTable(t, ruleset, header), "chain listener_guard {")
				if !found {
					t.Fatalf("%s has no listener guard", header)
				}

				for _, want := range append([]string{
					"type filter hook input priority filter; policy accept;",
					`iifname "lo" accept`, "ct status dnat accept",
				}, tc.drops...) {
					if !strings.Contains(guard, want) {
						t.Errorf("%s guard lacks %q:\n%s", header, want, guard)
					}
				}

				for _, unwanted := range tc.open {
					if strings.Contains(guard, unwanted) {
						t.Errorf("%s guard covers an inactive port %q", header, unwanted)
					}
				}
			}
		})
	}
}

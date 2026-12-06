package target_test

import (
	"strings"
	"testing"
	"unicode"

	"github.com/g0lab/g0efilter/agent/policy"
	"github.com/g0lab/g0efilter/grants/internal/target"
)

// A destination comes from a workload; whatever it sends, an accepted target
// must render to entries the agent accepts, naming exactly the host parsed.
func FuzzParse(f *testing.F) {
	for _, seed := range []string{
		"api.example.com", "*.example.com", "192.0.2.1", "a..b", "x", "API.Example.COM.", "api.example.com .",
	} {
		f.Add(seed, 443, "tcp")
	}

	f.Fuzz(func(t *testing.T, host string, port int, protocol string) {
		tgt, err := target.Parse(host, port, protocol)
		if err != nil {
			return
		}

		if strings.ContainsFunc(tgt.Host, notInAName) || tgt.Port < 1 || tgt.Port > 65535 {
			t.Fatalf("accepted %+v", tgt)
		}

		rule, err := policy.ParseGrantEntry(tgt.String())
		if err != nil || rule.Pattern != tgt.Host || rule.Port != tgt.Port || rule.Proto != tgt.Protocol {
			t.Fatalf("entry %q for %+v: rule %+v, %v", tgt.String(), tgt, rule, err)
		}
	})
}

func notInAName(r rune) bool {
	return strings.ContainsRune("*/:", r) || unicode.IsSpace(r)
}

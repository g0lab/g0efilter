package target_test

import (
	"testing"

	"github.com/g0lab/g0efilter/agent/policy"
	"github.com/g0lab/g0efilter/grants/internal/target"
)

func TestADestinationDefaultsToTCP443AndIsNormalised(t *testing.T) {
	t.Parallel()

	got, err := target.Parse(" API.Example.com. ", 0, "")
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}

	if got != (target.Target{Host: "api.example.com", Port: 443, Protocol: "tcp"}) {
		t.Errorf("Parse = %+v, want tcp/api.example.com:443", got)
	}

	if got.String() != "tcp/api.example.com:443" {
		t.Errorf("String = %q", got.String())
	}
}

// A request is shaped by the workload, so it must never name more than one host.
func TestADestinationAGrantMayNotNameIsRefused(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		host     string
		port     int
		protocol string
	}{
		"a wildcard":                      {"*.example.com", 443, "tcp"},
		"a regex":                         {`/^api\.example\.com$/`, 443, "tcp"},
		"an IPv4 address":                 {"192.0.2.10", 443, "tcp"},
		"an IPv6 address":                 {"2001:db8::1", 443, "tcp"},
		"a punycode label":                {"xn--80ak6aa92e.com", 443, "tcp"},
		"a Unicode name":                  {"b\u00fccher.example", 443, "tcp"},
		"an empty host":                   {"", 443, "tcp"},
		"a port out of range":             {"api.example.com", 70000, "tcp"},
		"a negative port":                 {"api.example.com", -1, "tcp"},
		"another protocol":                {"api.example.com", 443, "icmp"},
		"a host with a path":              {"api.example.com/x", 443, "tcp"},
		"a host with a port":              {"api.example.com:22", 443, "tcp"},
		"a space before the trailing dot": {"api.example.com .", 443, "tcp"},
		"a tab before the trailing dot":   {"api.example.com\t.", 443, "tcp"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, err := target.Parse(tc.host, tc.port, tc.protocol)
			if err == nil {
				t.Errorf("Parse accepted %+v", got)
			}
		})
	}
}

func TestTheEntryCarriesTheProtocolAndPortTheApproverSaw(t *testing.T) {
	t.Parallel()

	tgt := target.Target{Host: "api.example.com", Port: 8443, Protocol: "tcp"}

	rule, err := policy.ParseGrantEntry(tgt.String())
	if err != nil || !rule.Constrained() || rule.Port != 8443 || rule.Proto != policy.ProtoTCP {
		t.Errorf("entry %q parses to %+v, %v; want tcp port 8443 only", tgt.String(), rule, err)
	}
}

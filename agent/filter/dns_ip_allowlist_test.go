//nolint:testpackage // Exercises unexported DNS IP-allowlist internals.
package filter

import (
	"bytes"
	"log/slog"
	"net"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestIPAllowlistContains(t *testing.T) {
	t.Parallel()

	m := newIPAllowlist([]string{
		"40.89.244.232",
		"10.0.0.0/8",
		"2001:db8::/32",
		"::1",
		"  ",        // blank, ignored
		"not-an-ip", // malformed, ignored
	})

	if m.len() != 4 {
		t.Fatalf("len = %d, want 4", m.len())
	}

	cases := []struct {
		ip   string
		want bool
	}{
		{"40.89.244.232", true},
		{"40.89.244.233", false},
		{"10.1.2.3", true},  // inside 10.0.0.0/8
		{"11.0.0.1", false}, // outside
		{"2001:db8::1", true},
		{"2001:dead::1", false},
		{"::1", true},
		{"", false},
	}

	for _, c := range cases {
		if got := m.contains(net.ParseIP(c.ip)); got != c.want {
			t.Errorf("contains(%q) = %v, want %v", c.ip, got, c.want)
		}
	}
}

func TestIPAllowlistEmpty(t *testing.T) {
	t.Parallel()

	if m := newIPAllowlist(nil); m.len() != 0 {
		t.Errorf("nil entries: len = %d, want 0", m.len())
	}

	if m := newIPAllowlist([]string{"", "  "}); m.len() != 0 {
		t.Errorf("blank entries: len = %d, want 0", m.len())
	}
}

func TestIPAllowlistStripsPortConstraints(t *testing.T) {
	t.Parallel()

	m := newIPAllowlist([]string{
		"tcp/40.89.244.232:443",
		"udp/[2001:db8::/32]:53",
	})

	if m.len() != 2 {
		t.Fatalf("len = %d, want 2", m.len())
	}

	if !m.contains(net.ParseIP("40.89.244.232")) {
		t.Error("constrained IPv4 entry did not match its address")
	}

	if !m.contains(net.ParseIP("2001:db8::1")) {
		t.Error("constrained IPv6 CIDR did not match an address in its range")
	}

	if m.contains(net.ParseIP("2001:dead::1")) {
		t.Error("constrained IPv6 CIDR matched an address outside its range")
	}
}

func TestFilterToAllowlistedIPs(t *testing.T) {
	t.Parallel()

	handler := &dnsHandler{ipAllow: newIPAllowlist([]string{"40.89.244.232", "2001:db8::/32"})}

	resp := parsedReply(t, newQuery(t, "x.", typeA),
		resourceCNAME(t, "x.", "y.", 60),
		resourceA(t, "x.", "40.89.244.232", 60),  // keep
		resourceA(t, "x.", "1.2.3.4", 60),        // drop
		resourceAAAA(t, "x.", "2001:db8::1", 60), // keep
		resourceAAAA(t, "x.", "2606::1", 60),     // drop
	)

	kept := handler.filterToAllowlistedIPs(resp)
	if len(kept) != 3 {
		t.Fatalf("kept %d records, want 3", len(kept))
	}

	if kept[0].rtype != typeCNAME {
		t.Fatalf("first kept record is type %d, want CNAME", kept[0].rtype)
	}

	for _, rr := range kept[1:] {
		ip := net.IP(rr.rdata)
		if !ip.Equal(net.ParseIP("40.89.244.232")) && !ip.Equal(net.ParseIP("2001:db8::1")) {
			t.Errorf("unexpected address kept: %v", ip)
		}
	}
}

// TestResolveViaIPAllowlistNoIPsSkips proves the gate: with no IP allowlist the
// path returns false without forwarding upstream or writing a response, so a
// plain sinkhole still happens.
func TestResolveViaIPAllowlistNoIPsSkips(t *testing.T) {
	t.Parallel()

	handler := createDNSHandler(patternRules(nil), Options{})

	msg := newQuery(t, "blocked.example.com.", typeA)

	writer := &mockDNSResponseWriter{}

	if handler.resolveViaIPAllowlist(nil, writer, msg, "blocked.example.com", typeA, "1.1.1.1", 1234, "flow") {
		t.Error("resolveViaIPAllowlist returned true with an empty IP allowlist")
	}

	if len(writer.responses) != 0 {
		t.Errorf("expected no response written, got %d", len(writer.responses))
	}
}

// TestSiblingResolvesToAllowlistedIP proves an AAAA miss consults the A family
// (and vice versa) so a dual-stack host allowlisted by one family is reachable.
func TestSiblingResolvesToAllowlistedIP(t *testing.T) {
	t.Parallel()

	name := "dualstack.example."
	up := startTestUpstream(t, map[string][]dnsmessage.Resource{
		name + "/A":    {resourceA(t, name, "40.89.244.232", 60)},
		name + "/AAAA": {resourceAAAA(t, name, "2606:4700::1", 60)},
	})

	handler := createDNSHandler(patternRules(nil), Options{})
	handler.ipAllow = newIPAllowlist([]string{"40.89.244.232"})
	handler.upstreams = []string{up}

	if !handler.siblingResolvesToAllowlistedIP("dualstack.example", typeAAAA, workload) {
		t.Error("AAAA query: expected sibling A to be allowlisted")
	}

	if handler.siblingResolvesToAllowlistedIP("dualstack.example", typeA, workload) {
		t.Error("A query: sibling AAAA is not allowlisted, want false")
	}

	if handler.siblingResolvesToAllowlistedIP("dualstack.example", typeMX, workload) {
		t.Error("non-address qtype has no sibling, want false")
	}
}

// TestResolveViaIPAllowlistSiblingNoData proves the false-positive fix: an AAAA
// probe for an IPv4-only allowlisted host is answered with the zero-address
// sinkhole (not empty NODATA, which would make the resolver walk its search
// list), so the host stays reachable via IPv4 and no BLOCKED alert fires.
func TestResolveViaIPAllowlistSiblingSinkhole(t *testing.T) {
	t.Parallel()

	name := "dualstack.example."
	up := startTestUpstream(t, map[string][]dnsmessage.Resource{
		name + "/A":    {resourceA(t, name, "40.89.244.232", 60)},
		name + "/AAAA": {resourceAAAA(t, name, "2606:4700::1", 60)},
	})

	handler := createDNSHandler(patternRules(nil), Options{})
	handler.ipAllow = newIPAllowlist([]string{"40.89.244.232"})
	handler.upstreams = []string{up}

	writer := &mockDNSResponseWriter{}
	msg := newQuery(t, name, typeAAAA)

	if !handler.resolveViaIPAllowlist(nil, writer, msg, "dualstack.example", typeAAAA, "1.1.1.1", 1234, "flow") {
		t.Fatal("expected AAAA to be handled via sibling IP allowlist")
	}

	if len(writer.responses) != 1 {
		t.Fatalf("expected 1 response, got %d", len(writer.responses))
	}

	resp := writer.firstReply(t)
	if resp.RCode != dnsmessage.RCodeSuccess {
		t.Errorf("rcode = %v, want NOERROR", resp.RCode)
	}

	if len(resp.Answers) != 1 {
		t.Fatalf("expected 1 sinkhole answer, got %d", len(resp.Answers))
	}

	aaaa, ok := resp.Answers[0].Body.(*dnsmessage.AAAAResource)
	if !ok || aaaa.AAAA != [16]byte{} {
		t.Errorf("expected :: sinkhole answer, got %v", resp.Answers[0])
	}
}

// TestHandleAAAASiblingLogsAllowedNotBlocked drives the full handler and asserts
// the dual-stack AAAA probe logs ALLOWED, never the BLOCKED event that would
// trigger a notification.
func TestHandleAAAASiblingLogsAllowedNotBlocked(t *testing.T) {
	t.Parallel()

	name := "dualstack.example."
	up := startTestUpstream(t, map[string][]dnsmessage.Resource{
		name + "/A":    {resourceA(t, name, "40.89.244.232", 60)},
		name + "/AAAA": {resourceAAAA(t, name, "2606:4700::1", 60)},
	})

	var buf bytes.Buffer

	handler := createDNSHandler(patternRules(nil), Options{Logger: slog.New(slog.NewJSONHandler(&buf, nil))})
	handler.ipAllow = newIPAllowlist([]string{"40.89.244.232"})
	handler.upstreams = []string{up}

	handler.handle(&mockDNSResponseWriter{}, newQuery(t, name, typeAAAA))

	logged := buf.String()
	if strings.Contains(logged, "dns.blocked") || strings.Contains(logged, `"action":"BLOCKED"`) {
		t.Errorf("dual-stack AAAA must not emit a BLOCKED event, got: %s", logged)
	}

	if strings.Contains(logged, `"alert":true`) {
		t.Errorf("benign sibling sinkhole must not flag an alert, got: %s", logged)
	}

	if !strings.Contains(logged, "ip-allowlisted-other-family") {
		t.Errorf("expected ip-allowlisted-other-family note, got: %s", logged)
	}
}

// TestHandleAAAANeitherFamilyBlocks proves a genuine block still alerts: when no
// family resolves to an allowlisted IP the AAAA query is sinkholed and BLOCKED.
func TestHandleAAAANeitherFamilyBlocks(t *testing.T) {
	t.Parallel()

	name := "evil.example."
	up := startTestUpstream(t, map[string][]dnsmessage.Resource{
		name + "/A":    {resourceA(t, name, "203.0.113.7", 60)},
		name + "/AAAA": {resourceAAAA(t, name, "2606:4700::1", 60)},
	})

	var buf bytes.Buffer

	handler := createDNSHandler(patternRules(nil), Options{Logger: slog.New(slog.NewJSONHandler(&buf, nil))})
	handler.ipAllow = newIPAllowlist([]string{"40.89.244.232"})
	handler.upstreams = []string{up}

	handler.handle(&mockDNSResponseWriter{}, newQuery(t, name, typeAAAA))

	logged := buf.String()
	if !strings.Contains(logged, "dns.blocked") {
		t.Errorf("expected dns.blocked for a domain with no allowlisted IP, got: %s", logged)
	}

	if !strings.Contains(logged, `"alert":true`) {
		t.Errorf("genuine block must flag an alert, got: %s", logged)
	}
}

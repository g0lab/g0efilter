//nolint:testpackage // Need access to internal implementation details
package filter

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

func TestCheckExfilQuery(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		qname string
		qtype uint16
		want  string
	}{
		{"normal name passes", "github.com", typeA, ""},
		{"long-ish legit name passes", "gitea-pull-through-cache.abc123.r2.cloudflarestorage.com", typeA, ""},
		{"dkim-style name passes", "selector1._domainkey.example.com", typeTXT, ""},
		{"null query refused", "example.com", typeNULL, "null-query"},
		{
			"exfil-length label refused",
			strings.Repeat("a", 60) + ".tunnel.example.com",
			typeA,
			"label-too-long",
		},
		{
			"very long qname refused",
			strings.Repeat("abcd456789.", 21) + "example.com", // 242 chars total
			typeA,
			"qname-too-long",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := checkExfilQuery(tt.qname, tt.qtype); got != tt.want {
				t.Errorf("checkExfilQuery(%q) = %q, want %q", tt.qname, got, tt.want)
			}
		})
	}
}

func TestCheckExfilResponse(t *testing.T) {
	t.Parallel()

	if got := checkExfilResponse(nil); got != "" {
		t.Errorf("nil response = %q, want empty", got)
	}

	query := newQuery(t, "t.example.com.", typeTXT)

	normal := parsedReply(t, query, resourceA(t, "github.com.", "140.82.112.3", 60))
	if got := checkExfilResponse(normal); got != "" {
		t.Errorf("normal answer = %q, want empty", got)
	}

	withNull := parsedReply(t, query, resourceNULL(t, "x.example.com.", []byte("payload")))
	if got := checkExfilResponse(withNull); got != "null-record" {
		t.Errorf("NULL answer = %q, want null-record", got)
	}

	smallTXT := parsedReply(t, query, resourceTXT(t, "t.example.com.", 60, "v=spf1 include:_spf.example.com ~all"))
	if got := checkExfilResponse(smallTXT); got != "" {
		t.Errorf("small TXT = %q, want empty", got)
	}

	x, y := strings.Repeat("x", 200), strings.Repeat("y", 200)

	bigTXT := parsedReply(t, query,
		resourceTXT(t, "t.example.com.", 60, x, x, x), resourceTXT(t, "t.example.com.", 60, y, y, y))
	if got := checkExfilResponse(bigTXT); got != "txt-payload-too-large" {
		t.Errorf("1200 printable TXT octets = %q, want txt-payload-too-large", got)
	}

	// Unprintable octets count as miekg/dns's \DDD escapes did, four apiece.
	zeros, ones := strings.Repeat("\x00", 200), strings.Repeat("\x01", 200)

	binaryTXT := parsedReply(t, query, resourceTXT(t, "t.example.com.", 60, zeros, ones))
	if got := checkExfilResponse(binaryTXT); got != "txt-payload-too-large" {
		t.Errorf("400 binary TXT octets = %q, want txt-payload-too-large", got)
	}

	answers := make([]dnsmessage.Resource, 0, 300)
	for i := range 300 {
		answers = append(answers, resourceA(t, "a"+strconv.Itoa(i)+".example.com.", "192.0.2.1", 60))
	}

	if got := checkExfilResponse(parsedReply(t, query, answers...)); got != "response-too-large" {
		t.Errorf("300 A records = %q, want response-too-large", got)
	}
}

func TestDNSRateLimiter(t *testing.T) {
	t.Parallel()

	l := newDNSRateLimiter(0, 0)
	now := time.Now()
	l.now = func() time.Time { return now }

	// Burst allowance
	for i := range dnsRateLimitBurst {
		if !l.allow("10.0.0.1") {
			t.Fatalf("query %d within burst must pass", i)
		}
	}

	if l.allow("10.0.0.1") {
		t.Error("query beyond burst must be limited")
	}

	// A different source has its own bucket
	if !l.allow("10.0.0.2") {
		t.Error("other sources must not be affected")
	}

	// Refill after time passes
	now = now.Add(time.Second)

	if !l.allow("10.0.0.1") {
		t.Error("tokens must refill over time")
	}
}

func TestDNSRateLimiterCustomLimits(t *testing.T) {
	t.Parallel()

	l := newDNSRateLimiter(10, 5)
	now := time.Now()
	l.now = func() time.Time { return now }

	for i := range 5 {
		if !l.allow("10.0.0.1") {
			t.Fatalf("query %d within custom burst must pass", i)
		}
	}

	if l.allow("10.0.0.1") {
		t.Error("query beyond custom burst must be limited")
	}

	now = now.Add(100 * time.Millisecond)

	if !l.allow("10.0.0.1") {
		t.Error("token must refill at the custom rate")
	}

	if l.allow("10.0.0.1") {
		t.Error("only one token should have refilled")
	}

	d := newDNSRateLimiter(0, -1)
	if d.qps != dnsRateLimitQPS || d.burst != dnsRateLimitBurst {
		t.Errorf("defaults not applied: qps=%v burst=%v", d.qps, d.burst)
	}
}

func TestDNSRateLimiterBoundedUnderSourceFlood(t *testing.T) {
	t.Parallel()

	l := newDNSRateLimiter(0, 0)
	now := time.Now()
	l.now = func() time.Time { return now }

	// A flood of always-fresh spoofed sources: idle pruning never applies, so
	// the hard cap must bound the bucket map.
	for i := range rateLimiterMaxSources * 2 {
		l.allow("src-" + strconv.Itoa(i))

		now = now.Add(time.Millisecond)
	}

	if len(l.buckets) > rateLimiterMaxSources {
		t.Errorf("buckets = %d, want <= %d", len(l.buckets), rateLimiterMaxSources)
	}
}

func TestBlockExfilQueryModes(t *testing.T) {
	t.Parallel()

	longLabel := strings.Repeat("a", 60) + ".example.com"

	// Enforcing: violation answered with REFUSED
	h := &dnsHandler{opts: Options{DNSHardening: true}}
	w := &mockDNSResponseWriter{}
	query := newQuery(t, longLabel+".", typeA)

	if !h.blockExfilQuery(nil, w, query, longLabel, typeA, "1.2.3.4", 1234, "") {
		t.Error("hardening violation must block when enforcing")
	}

	if len(w.responses) != 1 || w.firstReply(t).RCode != dnsmessage.RCodeRefused {
		t.Error("expected REFUSED response")
	}

	// Audit mode: logged only, query proceeds
	hAudit := &dnsHandler{opts: Options{DNSHardening: true, AuditMode: true}}

	if hAudit.blockExfilQuery(nil, &mockDNSResponseWriter{}, query, longLabel, typeA, "1.2.3.4", 1234, "") {
		t.Error("audit mode must not block hardening violations")
	}

	// Hardening off: no checks
	hOff := &dnsHandler{opts: Options{}}
	if hOff.blockExfilQuery(nil, &mockDNSResponseWriter{}, query, longLabel, typeA, "1.2.3.4", 1234, "") {
		t.Error("disabled hardening must not block")
	}
}

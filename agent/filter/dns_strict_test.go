//nolint:testpackage // Need access to internal implementation details
package filter

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/agent/policy"
	"golang.org/x/net/dns/dnsmessage"
)

// strictReply is an upstream reply to q with the given rcode and answers.
func strictReply(t *testing.T, q *dnsQuery, rcode dnsmessage.RCode, answers ...dnsmessage.Resource) *dnsReply {
	t.Helper()

	raw := packMessage(t, dnsmessage.Message{
		Header: dnsmessage.Header{ID: 7, Response: true, RCode: rcode},
		Questions: []dnsmessage.Question{{
			Name: mustName(t, q.question.name), Type: dnsmessage.Type(q.question.qtype), Class: dnsmessage.ClassINET,
		}},
		Answers: answers,
	})

	reply, err := parseReply(raw, 7, q, false, false)
	if err != nil {
		t.Fatalf("parse reply: %v", err)
	}

	return reply
}

func TestDNSStrictOpensTheQueryNameAndItsCNAMEChain(t *testing.T) {
	t.Parallel()

	query := newQuery(t, "WWW.Example.com.", typeA)
	reply := strictReply(t, query, dnsmessage.RCodeSuccess,
		resourceCNAME(t, "www.example.com.", "edge.CDN.example.net.", 300),
		resourceCNAME(t, "edge.cdn.example.net.", "pop1.cdn.example.net.", 300),
		resourceA(t, "pop1.cdn.example.net.", "140.82.112.3", 60),
		resourceA(t, "POP1.cdn.example.net.", "140.82.112.4", 30),
		resourceAAAA(t, "pop1.cdn.example.net.", "2606:4700:4700::1111", 120),
	)

	ips, ttl, refused := strictAnswerIPs(query, reply, nil)

	// The AAAA answers an A query, so it is not this query's to open.
	if strings.Join(ips, ",") != "140.82.112.3,140.82.112.4" || ttl != 30 || len(refused) != 0 {
		t.Errorf("opened %v ttl %d refused %v, want both A records at TTL 30", ips, ttl, refused)
	}
}

// SECURITY: a resolver that adds records for other names cannot open them.
func TestDNSStrictIgnoresAnswersOffTheQueryNamesChain(t *testing.T) {
	t.Parallel()

	chaos := resourceA(t, "www.example.com.", "192.0.2.99", 60)
	chaos.Header.Class = dnsmessage.ClassCHAOS

	query := newQuery(t, "www.example.com.", typeA)
	reply := strictReply(t, query, dnsmessage.RCodeSuccess,
		resourceA(t, "evil.example.", "203.0.113.66", 60),
		resourceCNAME(t, "other.example.", "www.example.com.", 60),
		resourceA(t, "other.example.", "203.0.113.67", 60),
		chaos,
		resourceA(t, "www.example.com.", "192.0.2.10", 60),
	)

	if ips, _, _ := strictAnswerIPs(query, reply, nil); strings.Join(ips, ",") != "192.0.2.10" {
		t.Errorf("opened %v, want only the query name's own IN answer", ips)
	}
}

// A chain is followed for 16 hops and no further, and a loop ends it.
func TestDNSStrictBoundsTheCNAMEChain(t *testing.T) {
	t.Parallel()

	answers := make([]dnsmessage.Resource, 0, 22)
	for i := range 20 {
		answers = append(answers, resourceCNAME(t, "h"+strconv.Itoa(i)+".example.", "h"+strconv.Itoa(i+1)+".example.", 60))
	}

	answers = append(answers,
		resourceA(t, "h16.example.", "192.0.2.16", 60),
		resourceA(t, "h17.example.", "192.0.2.17", 60))

	query := newQuery(t, "h0.example.", typeA)
	reply := strictReply(t, query, dnsmessage.RCodeSuccess, answers...)

	if ips, _, _ := strictAnswerIPs(query, reply, nil); strings.Join(ips, ",") != "192.0.2.16" {
		t.Errorf("opened %v, want the answer 16 hops away and not 17", ips)
	}

	loop := newQuery(t, "a.example.", typeA)
	reply = strictReply(t, loop, dnsmessage.RCodeSuccess,
		resourceCNAME(t, "a.example.", "b.example.", 60),
		resourceCNAME(t, "b.example.", "a.example.", 60),
		resourceA(t, "b.example.", "192.0.2.2", 60))

	if ips, _, _ := strictAnswerIPs(loop, reply, nil); strings.Join(ips, ",") != "192.0.2.2" {
		t.Errorf("opened %v from a looping chain, want b's answer", ips)
	}
}

// Only a NOERROR reply to an A or AAAA query opens anything.
func TestDNSStrictOpensOnlyNOERRORAddressQueries(t *testing.T) {
	t.Parallel()

	nx := newQuery(t, "www.example.com.", typeA)
	if ips, _, _ := strictAnswerIPs(nx, strictReply(t, nx, dnsmessage.RCodeNameError,
		resourceA(t, "www.example.com.", "192.0.2.10", 60)), nil); len(ips) != 0 {
		t.Errorf("an NXDOMAIN reply opened %v", ips)
	}

	for _, qtype := range []uint16{typeTXT, 255, typeMX} {
		query := newQuery(t, "www.example.com.", qtype)
		reply := strictReply(t, query, dnsmessage.RCodeSuccess, resourceA(t, "www.example.com.", "192.0.2.10", 60))

		if ips, _, _ := strictAnswerIPs(query, reply, nil); len(ips) != 0 {
			t.Errorf("a %s query opened %v", typeString(qtype), ips)
		}
	}
}

// SECURITY: an allowed name resolving to the host, its link or cloud metadata
// opens nothing unless the IP allowlist names that address.
func TestDNSStrictRefusesSpecialPurposeAddressesUnlessAllowlisted(t *testing.T) {
	t.Parallel()

	refused := map[string]string{
		"127.0.0.1": "loopback", "::1": "loopback", "::ffff:127.0.0.1": "loopback",
		"0.0.0.0": "unspecified", "::": "unspecified", "0.1.2.3": "this-network",
		"169.254.169.254": "link-local", "::ffff:169.254.169.254": "link-local", "fe80::1": "link-local",
		"224.0.0.1": "multicast", "ff02::1": "multicast", "255.255.255.255": "broadcast",
	}

	for ip, reason := range refused {
		qtype, answer := uint16(typeA), resourceA
		if strings.Contains(ip, ":") {
			qtype, answer = uint16(typeAAAA), resourceAAAA
		}

		query := newQuery(t, "www.example.com.", qtype)
		reply := strictReply(t, query, dnsmessage.RCodeSuccess, answer(t, "www.example.com.", ip, 60))

		ips, _, got := strictAnswerIPs(query, reply, nil)
		if len(ips) != 0 || len(got) != 1 || got[0].reason != reason {
			t.Errorf("%s: opened %v refused %v, want refused as %s", ip, ips, got, reason)
		}

		// The policy refuses a mapped entry, so a mapped answer is allowlisted by its IPv4 form.
		entry := netip.MustParseAddr(ip).Unmap().String()

		allowed, _, _ := strictAnswerIPs(query, reply, newIPAllowlist([]string{entry}))
		if len(allowed) != 1 {
			t.Errorf("%s: an allowlisted special address was not opened", ip)
		}
	}

	if !newIPAllowlist([]string{"169.254.0.0/16"}).contains([]byte{169, 254, 169, 254}) {
		t.Error("a prefix covering the address must count as allowlisting it")
	}
}

// Private and shared ranges are ordinary service addresses and stay open.
func TestDNSStrictOpensPrivateAndSharedAddresses(t *testing.T) {
	t.Parallel()

	for _, ip := range []string{"10.0.0.5", "172.16.0.1", "192.168.1.1", "100.64.0.1", "fd00::1"} {
		qtype, answer := uint16(typeA), resourceA
		if strings.Contains(ip, ":") {
			qtype, answer = uint16(typeAAAA), resourceAAAA
		}

		query := newQuery(t, "www.example.com.", qtype)
		if ips, _, _ := strictAnswerIPs(query, strictReply(t, query, dnsmessage.RCodeSuccess,
			answer(t, "www.example.com.", ip, 60)), nil); len(ips) != 1 {
			t.Errorf("%s was not opened", ip)
		}
	}
}

// The client still gets the reply as relayed; only the kernel set is spared, and
// the refusal is logged.
func TestARefusedAddressIsLoggedAndNotOpenedButStillRelayed(t *testing.T) {
	t.Parallel()

	upstream := startTestUpstream(t, map[string][]dnsmessage.Resource{
		"metadata.example./A": {
			resourceA(t, "metadata.example.", "169.254.169.254", 60),
			resourceA(t, "metadata.example.", "192.0.2.10", 60),
		},
	})

	var (
		logs   bytes.Buffer
		opened []string
	)

	handler := createDNSHandler(patternRules([]string{"metadata.example"}), Options{
		Logger:       slog.New(slog.NewJSONHandler(&logs, nil)),
		DNSUpstreams: []string{upstream},
		OnResolved: func(ips []string, _ uint32, _ []policy.DomainRule, _ time.Time) {
			opened = append(opened, ips...)
		},
	})

	w := &mockDNSResponseWriter{}
	handler.handle(w, newQuery(t, "metadata.example.", typeA))

	if strings.Join(opened, ",") != "192.0.2.10" {
		t.Errorf("opened %v, want only 192.0.2.10", opened)
	}

	if answers := w.firstReply(t).Answers; len(answers) != 2 {
		t.Errorf("the client got %d answers, want the reply as relayed", len(answers))
	}

	for _, want := range []string{`"msg":"dns.resolved_ip_refused"`, `"ip":"169.254.169.254"`, `"reason":"link-local"`} {
		if !strings.Contains(logs.String(), want) {
			t.Errorf("the refusal log lacks %s: %s", want, logs.String())
		}
	}
}

func TestReportResolvedIPsInvokesHook(t *testing.T) {
	t.Parallel()

	var (
		gotIPs []string
		gotTTL uint32
	)

	h := &dnsHandler{
		opts: Options{
			OnResolved: func(ips []string, ttl uint32, _ []policy.DomainRule, _ time.Time) {
				gotIPs = ips
				gotTTL = ttl
			},
		},
	}

	query := newQuery(t, "github.com.", typeA)
	msg := parsedReply(t, query, resourceA(t, "github.com.", "140.82.112.3", 42))

	h.reportResolvedIPs(nil, query, msg, "github.com", patternRules([]string{"github.com"}).load().openings("github.com"))

	if len(gotIPs) != 1 || gotIPs[0] != "140.82.112.3" || gotTTL != 42 {
		t.Errorf("hook got ips=%v ttl=%d, want [140.82.112.3] 42", gotIPs, gotTTL)
	}
}

func TestReportResolvedIPsNilHookAndEmptyAnswer(t *testing.T) {
	t.Parallel()

	// nil hook must be a no-op
	rules := patternRules([]string{"example.com"}).load().openings("example.com")
	h := &dnsHandler{opts: Options{}}
	query := newQuery(t, "example.com.", typeA)
	empty := parsedReply(t, query)
	h.reportResolvedIPs(nil, query, empty, "example.com", rules)

	// hook must not fire for answers with no addresses
	called := false
	h2 := &dnsHandler{opts: Options{OnResolved: func(_ []string, _ uint32, _ []policy.DomainRule, _ time.Time) {
		called = true
	}}}
	h2.reportResolvedIPs(nil, query, empty, "example.com", rules)

	if called {
		t.Error("OnResolved must not fire when the answer has no A/AAAA records")
	}
}

func TestDNSStrictTakesTheMinimumTTLIncludingZero(t *testing.T) {
	t.Parallel()

	query := newQuery(t, "x.example.com.", typeA)
	msg := parsedReply(t, query,
		resourceA(t, "x.example.com.", "192.0.2.1", 0),
		resourceA(t, "x.example.com.", "192.0.2.2", 300),
	)

	if _, ttl, _ := strictAnswerIPs(query, msg, nil); ttl != 0 {
		t.Errorf("ttl = %d, want 0 (a TTL=0 record must not be overridden by a later, larger TTL)", ttl)
	}
}

func answerTTL(t *testing.T, handler *dnsHandler, name string) uint32 {
	t.Helper()

	w := &mockDNSResponseWriter{}
	handler.handle(w, newQuery(t, name+".", typeA))

	answers := w.firstReply(t).Answers
	if len(answers) != 1 {
		t.Fatalf("query %s: %d answers, want one", name, len(answers))
	}

	return answers[0].Header.TTL
}

// A client must ask again before the grant that opened an answer lapses, or it
// would connect to an address dns-strict has already closed.
func TestDNSStrictCapsTheTTLOfAnAnswerOnlyGrantsOpen(t *testing.T) {
	t.Parallel()

	upstream := startTestUpstream(t, map[string][]dnsmessage.Resource{
		"api.example.com./A":  {resourceA(t, "api.example.com.", "192.0.2.10", 3600)},
		"both.example.com./A": {resourceA(t, "both.example.com.", "192.0.2.11", 3600)},
	})

	lapses := time.Now().Add(2 * time.Minute)
	granted := grant("api.example.com", time.Now().Add(time.Hour))
	granted.Until = lapses

	handler := createDNSHandler(NewRules([]policy.DomainRule{{Pattern: "both.example.com"}},
		[]policy.Grant{granted, grant("both.example.com", lapses)}), Options{
		DNSUpstreams: []string{upstream},
		OnResolved:   func([]string, uint32, []policy.DomainRule, time.Time) {},
	})

	if got := answerTTL(t, handler, "api.example.com"); got > 120 || got < 110 {
		t.Errorf("granted answer TTL = %d, want at most the 120 seconds to its file's validUntil", got)
	}

	if got := answerTTL(t, handler, "both.example.com"); got != 3600 {
		t.Errorf("permanently allowed answer TTL = %d, want the upstream's 3600", got)
	}
}

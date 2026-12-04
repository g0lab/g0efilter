//nolint:testpackage // Need access to internal implementation details
package filter

import (
	"bytes"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func dnsMessageSeeds(f *testing.F) {
	f.Helper()

	f.Add(queryPacket(f, "example.com.", typeA, 0))
	f.Add(queryPacket(f, "example.com.", typeTXT, 1232))

	query := queryPacket(f, "example.com.", typeA, 0)
	f.Add(replyTo(f, query,
		resourceA(f, "example.com.", "1.2.3.4", 60),
		resourceAAAA(f, "example.com.", "2001:db8::1", 30),
		resourceCNAME(f, "example.com.", "other.example.", 10),
		resourceTXT(f, "example.com.", 10, "v=spf1 -all", "\x00\\\""),
	))

	f.Add([]byte{})
	f.Add([]byte{0x00})
	// A compression pointer to itself: the classic unpack loop.
	f.Add([]byte{0x00, 0x01, 0x80, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x0c})
	// A label containing a dot, which miekg/dns escaped and dnsmessage refuses.
	f.Add([]byte{
		0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x03, 'a', '.', 'b', 0x00, 0x00, 0x01, 0x00, 0x01,
	})
	// An AAAA record with no data, which dnsmessage reads 16 octets past.
	f.Add([]byte("00\x810\x00\x01\x00\x01\x00\x01\x00\x00\x000000\xc0!\x00\x1c000000\x00\x00\xc0!00\x0000000\x00\x10" +
		"0000000000000000"))
}

// questionOf builds the query a reply claims to answer, so the fuzzer reaches the
// record parsing past the ID and question checks.
func questionOf(wire []byte) (*dnsQuery, uint16, bool) {
	if len(wire) < dnsHeaderLen || be16(wire, 4) != 1 {
		return nil, 0, false
	}

	question, _, err := parseQuestion(wire, dnsHeaderLen)
	if err != nil {
		return nil, 0, false
	}

	return &dnsQuery{question: question, opt: nil, id: 0, flags: be16(wire, 2) & opcodeMask}, be16(wire, 0), true
}

// dns-strict allows a destination because a response named it, so what the agent
// harvests from a response is a policy decision made on attacker-supplied wire data.
func FuzzDNSResponseHandling(f *testing.F) {
	dnsMessageSeeds(f)

	f.Fuzz(func(t *testing.T, wire []byte) {
		query, id, ok := questionOf(wire)
		if !ok {
			return
		}

		reply, err := parseReply(wire, id, query, false, false)
		if err != nil {
			return
		}

		_ = checkExfilResponse(reply) // must never panic

		if !bytes.HasPrefix(wire, reply.msg) {
			t.Fatalf("relayed %x, which is not a prefix of the reply", reply.msg)
		}

		ips := replyIPs(reply)

		for _, ip := range ips {
			if net.ParseIP(ip) == nil {
				t.Fatalf("harvested %q, which is not an address", ip)
			}
		}

		// dnsmessage refuses some names this parser accepts, but where both read the
		// reply they must harvest the same addresses.
		var reference dnsmessage.Message
		if reference.Unpack(reply.msg) != nil {
			return
		}

		if want := referenceAddresses(reference); strings.Join(ips, ",") != strings.Join(want, ",") {
			t.Fatalf("harvested %v, dnsmessage reads %v", ips, want)
		}

		opened, _, _ := strictAnswerIPs(query, reply, nil)
		if want := referenceStrict(reference); strings.Join(opened, ",") != strings.Join(want, ",") {
			t.Fatalf("dns-strict opens %v, the reference %v", opened, want)
		}
	})
}

//nolint:gochecknoglobals // the reference's own list of special-purpose prefixes
var referenceSpecial = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("fe80::/10"),
	netip.MustParsePrefix("224.0.0.0/4"), netip.MustParsePrefix("ff00::/8"),
	netip.MustParsePrefix("255.255.255.255/32"),
}

// referenceStrict is what dns-strict should open, worked out on dnsmessage's parse.
func referenceStrict(msg dnsmessage.Message) []string {
	if msg.RCode != dnsmessage.RCodeSuccess || len(msg.Questions) != 1 ||
		(msg.Questions[0].Type != dnsmessage.TypeA && msg.Questions[0].Type != dnsmessage.TypeAAAA) {
		return nil
	}

	var ips []string

	for _, ip := range referenceAddressesOf(msg, msg.Questions[0].Type, referenceChain(msg)) {
		addr := netip.MustParseAddr(ip).Unmap()
		if !slices.ContainsFunc(referenceSpecial, func(p netip.Prefix) bool { return p.Contains(addr) }) {
			ips = append(ips, ip)
		}
	}

	return ips
}

func referenceChain(msg dnsmessage.Message) []string {
	chain := []string{strings.ToLower(msg.Questions[0].Name.String())}

	for range dnsMaxCNAMEHops {
		next := referenceTarget(msg, chain[len(chain)-1])
		if next == "" || slices.Contains(chain, next) {
			break
		}

		chain = append(chain, next)
	}

	return chain
}

func referenceTarget(msg dnsmessage.Message, owner string) string {
	for _, rr := range msg.Answers {
		body, ok := rr.Body.(*dnsmessage.CNAMEResource)
		if ok && rr.Header.Class == dnsmessage.ClassINET && strings.EqualFold(rr.Header.Name.String(), owner) {
			return strings.ToLower(body.CNAME.String())
		}
	}

	return ""
}

func referenceAddressesOf(msg dnsmessage.Message, qtype dnsmessage.Type, chain []string) []string {
	var ips []string

	for _, rr := range msg.Answers {
		if rr.Header.Type != qtype || rr.Header.Class != dnsmessage.ClassINET ||
			!slices.Contains(chain, strings.ToLower(rr.Header.Name.String())) {
			continue
		}

		ips = append(ips, referenceAddresses(dnsmessage.Message{Answers: []dnsmessage.Resource{rr}})...)
	}

	return ips
}

// referenceAddresses skips a record whose data is not an address long: dnsmessage
// reads the 4 or 16 octets past it anyway, where miekg/dns saw no address.
func referenceAddresses(msg dnsmessage.Message) []string {
	var ips []string

	for _, rr := range msg.Answers {
		switch body := rr.Body.(type) {
		case *dnsmessage.AResource:
			if rr.Header.Length == net.IPv4len {
				ips = append(ips, netip.AddrFrom4(body.A).String())
			}
		case *dnsmessage.AAAAResource:
			if rr.Header.Length == net.IPv6len {
				ips = append(ips, net.IP(body.AAAA[:]).String())
			}
		}
	}

	return ips
}

// The upstream reads exactly the question the policy decided on, and an OPT record
// with nothing of the client's but its capped payload size and DO bit.
func FuzzQueryForwarding(f *testing.F) {
	dnsMessageSeeds(f)

	f.Fuzz(func(t *testing.T, wire []byte) {
		query, action := parseQuery(wire)
		if action == queryIgnore {
			return
		}

		_ = query.reject(rcodeFormatError).wire(dnsMinUDPSize)

		if action != queryAccept || query.question == nil {
			return
		}

		_ = query.reply(rcodeRefused).wire(query.udpLimit())

		packet := query.upstreamPacket(0x1234)
		if len(packet) > dnsMaxForwardQuery {
			t.Fatalf("forwarded %d octets", len(packet))
		}

		forwarded, again := parseQuery(packet)
		if again != queryAccept || !sameQuestion(forwarded.question, query.question) {
			t.Fatalf("forwarded %+v for %+v", forwarded.question, query.question)
		}

		if !forwardedOPT(forwarded.opt, query.opt) || (query.opt != nil && !bytes.HasSuffix(packet, []byte{0, 0})) {
			t.Fatalf("forwarded EDNS0 %+v for %+v", forwarded.opt, query.opt)
		}
	})
}

func sameQuestion(a, b *dnsQuestion) bool {
	if a == nil || b == nil {
		return a == b
	}

	return bytes.Equal(a.wire, b.wire) && a.name == b.name && a.qtype == b.qtype && a.class == b.class
}

func forwardedOPT(forwarded, client *ednsOPT) bool {
	if forwarded == nil || client == nil {
		return forwarded == client
	}

	return forwarded.class == min(client.class, dnsForwardUDPSize) && forwarded.do == client.do
}

// A reply answers only the query it echoes: whatever the fuzzer sends, an accepted
// reply carries this query's ID and question.
func FuzzUpstreamReplyValidation(f *testing.F) {
	query, _ := parseQuery(queryPacket(f, "Allowed.Example.", typeA, 1232))
	f.Add(replyTo(f, queryPacket(f, "allowed.example.", typeA, 0), resourceA(f, "allowed.example.", "192.0.2.1", 60)))
	f.Add(replyTo(f, queryPacket(f, "evil.example.", typeA, 0), resourceA(f, "evil.example.", "192.0.2.66", 60)))
	f.Add([]byte{0x10, 0x92, 0x81, 0x82, 0, 0, 0, 0, 0, 0, 0, 0})

	f.Fuzz(func(t *testing.T, wire []byte) {
		reply, err := parseReply(wire, 4242, query, true, false)
		if err != nil {
			return
		}

		if be16(wire, 0) != 4242 {
			t.Fatalf("accepted a reply with ID %d", be16(wire, 0))
		}

		if be16(wire, 4) != 1 {
			t.Fatalf("accepted a reply with %d questions, rcode %d", be16(wire, 4), reply.rcode)
		}

		question, _, err := parseQuestion(wire, dnsHeaderLen)
		if err != nil || !equalFoldName(question.wire, query.question.wire) || question.qtype != typeA {
			t.Fatalf("accepted a reply to another question: %+v", question)
		}
	})
}

// entryAddress strips the optional protocol prefix and port from an allowlist entry.
func entryAddress(entry string) string {
	if proto, rest, found := strings.Cut(entry, "/"); found {
		switch strings.ToLower(proto) {
		case "tcp", "udp":
			entry = rest
		}
	}

	if strings.HasPrefix(entry, "[") {
		end := strings.Index(entry, "]")
		if end < 0 {
			return ""
		}

		return entry[1:end]
	}

	// An IPv6 literal has two or more colons, so a single one marks a port.
	if strings.Count(entry, ":") == 1 {
		host, _, err := net.SplitHostPort(entry)
		if err != nil {
			return ""
		}

		return host
	}

	return entry
}

// referenceCovers re-parses one allowlist entry with net/netip, an address
// implementation independent of the net.IPNet path the allowlist uses.
func referenceCovers(entry, ipText string) (bool, bool) {
	addr, err := netip.ParseAddr(ipText)
	if err != nil {
		return false, false
	}

	host := entryAddress(strings.TrimSpace(entry))
	if host == "" {
		return false, false
	}

	prefix, prefixErr := netip.ParsePrefix(host)
	if prefixErr == nil {
		return prefix.Masked().Contains(addr.Unmap()) || prefix.Masked().Contains(addr), true
	}

	other, err := netip.ParseAddr(host)
	if err != nil {
		return false, false
	}

	return other.Unmap() == addr.Unmap(), true
}

// An IP the allowlist admits must be covered by an entry that actually names it.
// The check is one-directional on purpose: only the permissive direction is a
// security failure, so a conservative disagreement never fails the run.
func FuzzIPAllowlistNeverWidens(f *testing.F) {
	for _, seed := range []struct{ entries, ip string }{
		{"1.2.3.4", "1.2.3.4"},
		{"10.0.0.0/8", "10.1.2.3"},
		{"10.0.0.0/8", "11.1.2.3"},
		{"tcp/1.2.3.4:443", "1.2.3.4"},
		{"2001:db8::/32", "2001:db8::1"},
		{"::ffff:1.2.3.4", "1.2.3.4"},
		{"0.0.0.0/0", "8.8.8.8"},
		{"1.2.3.4\n10.0.0.0/8", "10.0.0.1"},
		{"", "1.2.3.4"},
		{"not-an-ip", "1.2.3.4"},
		{"tCP/1.2.3.4:1", "1.2.3.4"},
		{"0.0.0.0/00:1", "0.0.0.0"},
		{"10.0.0.0/08", "11.0.0.1"},
		{"[2001:db8::1]", "2001:db8::1"},
	} {
		f.Add(seed.entries, seed.ip)
	}

	f.Fuzz(func(t *testing.T, entries, ipText string) {
		ip := net.ParseIP(ipText)
		if ip == nil {
			return
		}

		lines := strings.Split(entries, "\n")

		if !newIPAllowlist(lines).contains(ip) {
			return
		}

		for _, entry := range lines {
			covers, parsed := referenceCovers(entry, ipText)
			if parsed && covers {
				return
			}
		}

		t.Fatalf("%q was allowed, but no entry in %q covers it", ipText, entries)
	})
}

//nolint:testpackage // Builds queries and replies for the unexported DNS internals.
package filter

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

// The tests build messages with dnsmessage, an encoder independent of the parser
// they test, and check replies by parsing them with it too.

// workload is where a workload's queries come from: they ask 127.0.0.11, over loopback.
const workload = "127.0.0.1"

func mustName(tb testing.TB, name string) dnsmessage.Name {
	tb.Helper()

	n, err := dnsmessage.NewName(name)
	if err != nil {
		tb.Fatalf("name %q: %v", name, err)
	}

	return n
}

func packMessage(tb testing.TB, msg dnsmessage.Message) []byte {
	tb.Helper()

	raw, err := msg.Pack()
	if err != nil {
		tb.Fatalf("pack: %v", err)
	}

	return raw
}

// queryPacket is a client query for name and qtype, with an OPT record when
// udpSize is not zero.
func queryPacket(tb testing.TB, name string, qtype uint16, udpSize uint16) []byte {
	tb.Helper()

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{ID: 4242, RecursionDesired: true},
		Questions: []dnsmessage.Question{{
			Name:  mustName(tb, name),
			Type:  dnsmessage.Type(qtype),
			Class: dnsmessage.ClassINET,
		}},
	}

	if udpSize != 0 {
		var opt dnsmessage.ResourceHeader

		err := opt.SetEDNS0(int(udpSize), dnsmessage.RCodeSuccess, false)
		if err != nil {
			tb.Fatalf("edns0: %v", err)
		}

		msg.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	}

	return packMessage(tb, msg)
}

// newQuery parses a client query for name and qtype as the server would.
func newQuery(tb testing.TB, name string, qtype uint16) *dnsQuery {
	tb.Helper()

	query, action := parseQuery(queryPacket(tb, name, qtype, 0))
	if action != queryAccept {
		tb.Fatalf("query %s/%d: action %d, want accept", name, qtype, action)
	}

	return query
}

func unpackMessage(tb testing.TB, raw []byte) dnsmessage.Message {
	tb.Helper()

	var msg dnsmessage.Message

	err := msg.Unpack(raw)
	if err != nil {
		tb.Fatalf("unpack reply: %v", err)
	}

	return msg
}

// mockDNSResponseWriter records the replies a handler writes.
type mockDNSResponseWriter struct {
	localAddr  net.Addr
	remoteAddr net.Addr
	responses  []*dnsResponse
	mu         sync.Mutex
}

func (m *mockDNSResponseWriter) LocalAddr() net.Addr {
	if m.localAddr != nil {
		return m.localAddr
	}

	return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53}
}

func (m *mockDNSResponseWriter) RemoteAddr() net.Addr {
	if m.remoteAddr != nil {
		return m.remoteAddr
	}

	return &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345}
}

func (m *mockDNSResponseWriter) Reply(resp *dnsResponse) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	m.responses = append(m.responses, resp)

	return nil
}

// firstReply parses the first reply as a TCP client would receive it.
func (m *mockDNSResponseWriter) firstReply(tb testing.TB) dnsmessage.Message {
	tb.Helper()

	m.mu.Lock()
	defer m.mu.Unlock()

	if len(m.responses) == 0 {
		tb.Fatal("no reply was written")
	}

	return unpackMessage(tb, m.responses[0].wire(dnsMaxMsgSize))
}

func resourceA(tb testing.TB, name, ip string, ttl uint32) dnsmessage.Resource {
	tb.Helper()

	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: mustName(tb, name), Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   &dnsmessage.AResource{A: netip.MustParseAddr(ip).As4()},
	}
}

func resourceAAAA(tb testing.TB, name, ip string, ttl uint32) dnsmessage.Resource {
	tb.Helper()

	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: mustName(tb, name), Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   &dnsmessage.AAAAResource{AAAA: netip.MustParseAddr(ip).As16()},
	}
}

func resourceCNAME(tb testing.TB, name, target string, ttl uint32) dnsmessage.Resource {
	tb.Helper()

	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: mustName(tb, name), Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   &dnsmessage.CNAMEResource{CNAME: mustName(tb, target)},
	}
}

func resourceTXT(tb testing.TB, name string, ttl uint32, text ...string) dnsmessage.Resource {
	tb.Helper()

	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: mustName(tb, name), Class: dnsmessage.ClassINET, TTL: ttl},
		Body:   &dnsmessage.TXTResource{TXT: text},
	}
}

func resourceNULL(tb testing.TB, name string, data []byte) dnsmessage.Resource {
	tb.Helper()

	return dnsmessage.Resource{
		Header: dnsmessage.ResourceHeader{Name: mustName(tb, name), Class: dnsmessage.ClassINET, TTL: 60},
		Body:   &dnsmessage.UnknownResource{Type: typeNULL, Data: data},
	}
}

// replyTo answers a forwarded query with answers, echoing its ID and question.
func replyTo(tb testing.TB, query []byte, answers ...dnsmessage.Resource) []byte {
	tb.Helper()

	q := unpackMessage(tb, query)

	// Pack records each length into its Resource, so a shared fixture is copied first.
	answers = append([]dnsmessage.Resource(nil), answers...)

	return packMessage(tb, dnsmessage.Message{
		Header: dnsmessage.Header{
			ID: q.ID, Response: true, OpCode: q.OpCode, RecursionDesired: q.RecursionDesired,
			RecursionAvailable: true,
		},
		Questions: q.Questions,
		Answers:   answers,
	})
}

// replyFrom builds a reply for answers taken from records keyed "<qname>/<qtype>",
// the qname lower-cased with its trailing dot (e.g. "host.example./AAAA").
func replyFrom(tb testing.TB, records map[string][]dnsmessage.Resource) func([]byte) []byte {
	tb.Helper()

	return func(query []byte) []byte {
		q := unpackMessage(tb, query)

		var answers []dnsmessage.Resource

		if len(q.Questions) > 0 {
			question := q.Questions[0]
			answers = records[strings.ToLower(question.Name.String())+"/"+typeString(uint16(question.Type))]
		}

		return replyTo(tb, query, answers...)
	}
}

// startTestUpstream answers forwarded queries from records keyed as replyFrom reads them.
func startTestUpstream(t *testing.T, records map[string][]dnsmessage.Resource) string {
	t.Helper()

	return startUpstream(t, replyFrom(t, records), nil)
}

// startUpstream serves UDP queries with udp and, when tcp is not nil, TCP queries on
// the same port with tcp. A nil reply sends nothing.
func startUpstream(t *testing.T, udp, tcp func([]byte) []byte) string {
	t.Helper()

	pc, ln := listenUpstream(t, tcp != nil)

	t.Cleanup(func() { _ = pc.Close() })

	go serveUpstreamUDP(pc, udp)

	if ln != nil {
		t.Cleanup(func() { _ = ln.Close() })

		go serveUpstreamTCP(ln, tcp)
	}

	return pc.LocalAddr().String()
}

// upstreamBindAttempts bounds the draws for a port free for both UDP and TCP.
const upstreamBindAttempts = 10

// listenUpstream binds UDP on a free port and, withTCP, TCP on the same number. Another
// socket may already hold that number for TCP, so a clash draws a new port.
func listenUpstream(t *testing.T, withTCP bool) (net.PacketConn, net.Listener) {
	t.Helper()

	var lc net.ListenConfig

	for range upstreamBindAttempts {
		pc, err := lc.ListenPacket(context.Background(), "udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen upstream: %v", err)
		}

		if !withTCP {
			return pc, nil
		}

		ln, err := lc.Listen(context.Background(), "tcp", pc.LocalAddr().String())
		if err == nil {
			return pc, ln
		}

		_ = pc.Close()

		if !errors.Is(err, syscall.EADDRINUSE) {
			t.Fatalf("listen upstream tcp: %v", err)
		}
	}

	t.Fatalf("no port was free for both UDP and TCP in %d draws", upstreamBindAttempts)

	return nil, nil
}

func serveUpstreamUDP(pc net.PacketConn, reply func([]byte) []byte) {
	buf := make([]byte, dnsMaxMsgSize)

	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}

		if out := reply(append([]byte(nil), buf[:n]...)); out != nil {
			_, _ = pc.WriteTo(out, from)
		}
	}
}

func serveUpstreamTCP(ln net.Listener, reply func([]byte) []byte) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}

		go func() {
			defer func() { _ = conn.Close() }()

			query, err := readFramed(conn)
			if err != nil {
				return
			}

			if out := reply(query); out != nil {
				_, _ = conn.Write(binary.BigEndian.AppendUint16(nil, uint16(len(out)))) //nolint:gosec // test replies are small
				_, _ = conn.Write(out)
			}
		}()
	}
}

// parsedReply is the upstream reply to q carrying answers, checked as the client checks it.
func parsedReply(tb testing.TB, q *dnsQuery, answers ...dnsmessage.Resource) *dnsReply {
	tb.Helper()

	const id = 777

	raw := packMessage(tb, dnsmessage.Message{
		Header: dnsmessage.Header{ID: id, Response: true, RecursionAvailable: true},
		Questions: []dnsmessage.Question{{
			Name:  mustName(tb, q.question.name),
			Type:  dnsmessage.Type(q.question.qtype),
			Class: dnsmessage.Class(q.question.class),
		}},
		Answers: answers,
	})

	reply, err := parseReply(raw, id, q, false, false)
	if err != nil {
		tb.Fatalf("parse reply: %v", err)
	}

	return reply
}

// replyIPs lists every address a reply's answers carried, as the client sees them.
func replyIPs(reply *dnsReply) []string {
	var ips []string

	for _, record := range reply.records {
		if record.ip != nil {
			ips = append(ips, record.ip.String())
		}
	}

	return ips
}

//nolint:testpackage // Drives the unexported DNS wire format, client and server.
package filter

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// ednsQuery is a query whose OPT record carries payload size, flags and options.
func ednsQuery(t *testing.T, name string, size uint16, do bool, options ...dnsmessage.Option) []byte {
	t.Helper()

	var opt dnsmessage.ResourceHeader

	err := opt.SetEDNS0(int(size), dnsmessage.RCodeSuccess, do)
	if err != nil {
		t.Fatal(err)
	}

	opt.TTL |= 1 << 16 // EDNS version 1

	return packMessage(t, dnsmessage.Message{
		Header:      dnsmessage.Header{ID: 4242, RecursionDesired: true},
		Questions:   []dnsmessage.Question{{Name: mustName(t, name), Type: dnsmessage.TypeA, Class: dnsmessage.ClassINET}},
		Additionals: []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{Options: options}}},
	})
}

// SECURITY: the upstream sees no option data and no payload size past 1232.
func TestTheForwardedOPTRecordIsRebuiltBare(t *testing.T) {
	t.Parallel()

	cookie := dnsmessage.Option{Code: 10, Data: bytes.Repeat([]byte{0xab}, 40)}
	query, action := parseQuery(ednsQuery(t, "www.example.", 65000, true, cookie))

	if action != queryAccept {
		t.Fatalf("action = %d", action)
	}

	forwarded := unpackMessage(t, query.upstreamPacket(1))
	if len(forwarded.Additionals) != 1 {
		t.Fatalf("additionals = %v", forwarded.Additionals)
	}

	opt := forwarded.Additionals[0]
	body, _ := opt.Body.(*dnsmessage.OPTResource)

	if opt.Header.Class != dnsForwardUDPSize || opt.Header.TTL != ednsDO || len(body.Options) != 0 {
		t.Errorf("forwarded OPT class %d TTL %#x options %v, want 1232, DO only, none",
			opt.Header.Class, opt.Header.TTL, body.Options)
	}

	small, _ := parseQuery(ednsQuery(t, "www.example.", 800, false))
	if got := unpackMessage(t, small.upstreamPacket(1)).Additionals[0].Header; got.Class != 800 || got.TTL != 0 {
		t.Errorf("a client asking for 800 forwarded class %d TTL %#x", got.Class, got.TTL)
	}
}

// bigQuery is a 5000-octet EDNS0 query: legal, but past the UDP read cap.
func bigQuery(t *testing.T) []byte {
	t.Helper()

	return ednsQuery(t, "www.example.", 1232, false, dnsmessage.Option{Code: 12, Data: make([]byte, 4900)})
}

// A query past 4 KiB over UDP is read cut short and refused, as miekg/dns refused
// past 512; over TCP it is answered, its options never forwarded.
func TestAQueryPastTheUDPReadCapIsRefusedOverUDPButAnsweredOverTCP(t *testing.T) {
	t.Parallel()

	upstream := startUpstream(t, replyFrom(t, map[string][]dnsmessage.Resource{
		"www.example./A": {resourceA(t, "www.example.", "192.0.2.10", 60)},
	}), nil)
	handler := forwardingHandler(t, upstream)
	query := bigQuery(t)

	udp := dialServer(t, "udp", startServer(t, "udp", handler, nil))

	_, err := udp.Write(query)
	if err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, dnsMaxMsgSize)

	n, err := udp.Read(buf)
	if err != nil || be16(buf[:n], 2)&rcodeMask != rcodeFormatError {
		t.Errorf("UDP reply %x, %v; want FORMERR", buf[:n], err)
	}

	tcp := dialServer(t, "tcp", startServer(t, "tcp", handler, nil))

	frame, err := frameTCP(query)
	if err != nil {
		t.Fatal(err)
	}

	_, err = tcp.Write(frame)
	if err != nil {
		t.Fatal(err)
	}

	reply, err := readFramed(tcp)
	if err != nil || len(unpackMessage(t, reply).Answers) != 1 {
		t.Errorf("TCP reply %x, %v; want the answer", reply, err)
	}
}

// SECURITY: a name compressed into option data still forwards in one small
// datagram, and nothing past 65535 octets is ever framed.
func TestAForwardedQueryIsBoundedAndFramingRefusesAnOverflow(t *testing.T) {
	t.Parallel()

	label := append([]byte{63}, bytes.Repeat([]byte{'a'}, 63)...)
	longName := append(bytes.Repeat(label, 3), 61)
	longName = append(append(longName, bytes.Repeat([]byte{'b'}, 61)...), 0)

	// The question is a pointer forward into the OPT record's option data, where
	// a 255-octet name sits.
	const nameAt = dnsHeaderLen + 6 + optRecordLen + 4 // past the question, OPT header and option header

	optionData := append([]byte{0, 99, 0, 255}, longName...)

	msg := header(1, flagRD, 1, 0, 0, 1)
	msg = append(msg, 0xc0, nameAt, 0, 1, 0, 1)
	msg = append(msg, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 1, 3) // rdlength 259
	msg = append(msg, optionData...)

	query, action := parseQuery(msg)
	if action != queryAccept || len(query.question.wire) != len(longName) {
		t.Fatalf("action %d question %+v", action, query.question)
	}

	if packet := query.upstreamPacket(7); len(packet) > dnsMaxForwardQuery {
		t.Errorf("forwarded %d octets", len(packet))
	}

	_, err := frameTCP(make([]byte, dnsMaxMsgSize+1))
	if !errors.Is(err, errDNSTooLong) {
		t.Errorf("framing 65536 octets = %v, want refused", err)
	}
}

// SECURITY: a truncated reply for a small client carries a bare OPT record, its
// extended rcode kept and the upstream's options dropped, and always fits.
func TestATruncatedRelayFitsTheClientWithABareOPT(t *testing.T) {
	t.Parallel()

	query, _ := parseQuery(queryPacket(t, "big.example.", typeA, 0))

	var opt dnsmessage.ResourceHeader

	_ = opt.SetEDNS0(4096, dnsmessage.RCodeSuccess, true)
	opt.TTL |= 0x01 << 24 // extended rcode 16, BADVERS/BADSIG

	answers := make([]dnsmessage.Resource, 0, 200)
	for range 200 {
		answers = append(answers, resourceA(t, "big.example.", "192.0.2.1", 60))
	}

	raw := packMessage(t, dnsmessage.Message{
		Header:    dnsmessage.Header{ID: 9, Response: true},
		Questions: []dnsmessage.Question{{Name: mustName(t, "big.example."), Type: dnsmessage.TypeA, Class: 1}},
		Answers:   answers,
		Additionals: []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{
			Options: []dnsmessage.Option{{Code: 12, Data: make([]byte, 3000)}},
		}}},
	})

	reply, err := parseReply(raw, 9, query, false, false)
	if err != nil {
		t.Fatal(err)
	}

	cut := relayReply(query, reply).wire(dnsMinUDPSize)
	if len(cut) > dnsMinUDPSize {
		t.Fatalf("sent %d octets to a 512-octet client", len(cut))
	}

	msg := unpackMessage(t, cut)
	if !msg.Truncated || len(msg.Additionals) != 1 {
		t.Fatalf("truncated reply = %+v", msg)
	}

	body, _ := msg.Additionals[0].Body.(*dnsmessage.OPTResource)
	if len(body.Options) != 0 || msg.Additionals[0].Header.TTL>>24 != 1 {
		t.Errorf("OPT %+v, want no options and the extended rcode", msg.Additionals[0])
	}

	// With no room for the OPT record it is dropped rather than overrunning.
	if tiny := relayReply(query, reply).wire(dnsHeaderLen + 18); be16(tiny, 10) != 0 {
		t.Errorf("a reply with no room kept its OPT record: %x", tiny)
	}
}

func noQuestionReply(rcode uint16) func([]byte) []byte {
	return func(query []byte) []byte {
		return header(be16(query, 0), flagQR|rcode, 0, 0, 0, 0)
	}
}

// SECURITY: a question-less reply never reaches the client. An error fails the
// attempt at once and the next upstream answers; anything else is ignored.
func TestARepliesWithoutAQuestionAreNeverRelayed(t *testing.T) {
	t.Parallel()

	answer := replyFrom(t, map[string][]dnsmessage.Resource{
		"www.example./A": {resourceA(t, "www.example.", "192.0.2.10", 60)},
	})

	for _, rcode := range []uint16{rcodeFormatError, rcodeServerFailure, rcodeNotImplemented, rcodeRefused} {
		failing := startUpstream(t, noQuestionReply(rcode), nil)
		handler := forwardingHandler(t, failing)
		handler.upstreams = append(handler.upstreams, startUpstream(t, answer, nil))

		start := time.Now()

		reply, err := handler.forward(newQuery(t, "www.example.", typeA), workload)
		if err != nil {
			t.Fatalf("rcode %d: forward: %v", rcode, err)
		}

		if ips := replyIPs(reply); len(ips) != 1 || time.Since(start) > 500*time.Millisecond {
			t.Errorf("rcode %d: got %v after %v, want the next upstream's answer at once", rcode, ips, time.Since(start))
		}
	}

	// An NXDOMAIN without the question proves nothing about the query, so it is
	// ignored and the real answer that follows is taken.
	var lc net.ListenConfig

	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, dnsMaxMsgSize)

		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}

		_, _ = pc.WriteTo(noQuestionReply(rcodeNameError)(buf[:n]), from)
		_, _ = pc.WriteTo(answer(buf[:n]), from)
	}()

	reply, err := forwardingHandler(t, pc.LocalAddr().String()).forward(newQuery(t, "www.example.", typeA), workload)
	if err != nil || reply.rcode != rcodeSuccess {
		t.Errorf("forward = %+v, %v; want the real answer", reply, err)
	}
}

// A silent first upstream spends only its share of the timeout, so the next one
// still answers within the same overall budget.
func TestASilentUpstreamLeavesTimeForTheNext(t *testing.T) {
	t.Parallel()

	silent := startUpstream(t, func([]byte) []byte { return nil }, nil)
	handler := forwardingHandler(t, silent)
	handler.upstreams = append(handler.upstreams, startUpstream(t, replyFrom(t, map[string][]dnsmessage.Resource{
		"www.example./A": {resourceA(t, "www.example.", "192.0.2.10", 60)},
	}), nil))

	start := time.Now()

	reply, err := handler.forward(newQuery(t, "www.example.", typeA), workload)
	if err != nil {
		t.Fatalf("forward: %v", err)
	}

	if ips := replyIPs(reply); len(ips) != 1 || time.Since(start) > handler.timeout {
		t.Errorf("got %v after %v, want the second upstream's answer within %v", ips, time.Since(start), handler.timeout)
	}
}

// stalledTCPUpstream truncates every UDP reply and accepts TCP connections it never answers.
func stalledTCPUpstream(t *testing.T) string {
	t.Helper()

	var lc net.ListenConfig

	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	ln, err := lc.Listen(t.Context(), "tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})

	t.Cleanup(func() {
		close(done)

		_ = pc.Close()
		_ = ln.Close()
	})

	go serveUpstreamUDP(pc, func(query []byte) []byte {
		reply := replyTo(t, query)
		binary.BigEndian.PutUint16(reply[2:], be16(reply, 2)|flagTC)

		return reply
	})

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}

			go func() {
				<-done

				_ = conn.Close()
			}()
		}
	}()

	return pc.LocalAddr().String()
}

// A truncated reply's TCP retry spends only its upstream's share, so a stalled one
// still leaves the next upstream time to answer.
func TestAStalledTCPRetryLeavesTimeForTheNextUpstream(t *testing.T) {
	t.Parallel()

	handler := forwardingHandler(t, stalledTCPUpstream(t))
	handler.upstreams = append(handler.upstreams, startUpstream(t, replyFrom(t, map[string][]dnsmessage.Resource{
		"www.example./A": {resourceA(t, "www.example.", "192.0.2.10", 60)},
	}), nil))

	start := time.Now()

	reply, err := handler.forward(newQuery(t, "www.example.", typeA), workload)
	if err != nil {
		t.Fatalf("forward: %v", err)
	}

	if ips := replyIPs(reply); len(ips) != 1 || time.Since(start) > handler.timeout {
		t.Errorf("got %v after %v, want the second upstream's answer within %v", ips, time.Since(start), handler.timeout)
	}
}

// When every upstream fails, the error says which one failed last and how.
func TestAFailedForwardReportsTheLastUpstreamsError(t *testing.T) {
	t.Parallel()

	stalled := stalledTCPUpstream(t)

	_, err := forwardingHandler(t, stalled).forward(newQuery(t, "www.example.", typeA), workload)
	if err == nil || !strings.Contains(err.Error(), "upstream "+stalled+" over tcp") {
		t.Errorf("forward error = %v, want the stalled TCP retry named", err)
	}
}

// hostileReply fills a 64 KiB reply with answers whose owners are two-octet pointers.
func hostileReply(t *testing.T, query *dnsQuery, count int, rtype uint16) []byte {
	t.Helper()

	msg := header(9, flagQR, 1, uint16(count), 0, 0) //nolint:gosec // a test count
	msg = append(append(msg, query.question.wire...), 0, typeA, 0, 1)

	for range count {
		msg = append(msg, 0xc0, dnsHeaderLen)
		msg = binary.BigEndian.AppendUint16(msg, rtype)
		msg = append(msg, 0, 1, 0, 0, 0, 60)

		if rtype == typeNS {
			msg = append(msg, 0, 2, 0xc0, dnsHeaderLen)
		} else {
			msg = append(msg, 0, 4, 192, 0, 2, 1)
		}
	}

	return msg
}

func allocated(run func()) uint64 {
	var before, after runtime.MemStats

	runtime.GC()
	runtime.ReadMemStats(&before)
	run()
	runtime.ReadMemStats(&after)

	return after.TotalAlloc - before.TotalAlloc
}

// SECURITY: a hostile 64 KiB reply costs kilobytes, not megabytes: names only
// measured are never built, collected answers are capped and refused past the cap,
// and a reply too big for its client is cut before it is encoded.
//
//nolint:paralleltest // measures the heap, so runs alone
func TestHostileRepliesCostLittleMemory(t *testing.T) {
	query := newQuery(t, "www.example.", typeA)

	measured := hostileReply(t, query, 4000, typeNS)
	if got := allocated(func() { _, _ = parseReply(measured, 9, query, false, false) }); got > 64<<10 {
		t.Errorf("4000 NS records allocated %d octets", got)
	}

	addresses := hostileReply(t, query, 4000, typeA)

	var err error

	if got := allocated(func() { _, err = parseReply(addresses, 9, query, false, false) }); got > 1<<20 {
		t.Errorf("4000 A records allocated %d octets", got)
	}

	if !errors.Is(err, errDNSTooManyRecords) {
		t.Errorf("4000 A records = %v, want refused whole", err)
	}

	reply, err := parseReply(hostileReply(t, query, dnsMaxAnswerRecords, typeA), 9, query, false, false)
	if err != nil || len(reply.records) != dnsMaxAnswerRecords {
		t.Fatalf("a reply at the cap = %v with %d records, want every one", err, len(reply.records))
	}

	resp := query.reply(rcodeSuccess)
	resp.answers = make([]dnsRR, 0, len(reply.records))

	for _, record := range reply.records {
		resp.answers = append(resp.answers, record.rr)
	}

	var cut []byte

	if got := allocated(func() { cut = resp.wire(dnsMinUDPSize) }); got > 4<<10 {
		t.Errorf("cutting 1024 answers for a UDP client allocated %d octets", got)
	}

	if be16(cut, 2)&flagTC == 0 || len(cut) > dnsMinUDPSize {
		t.Errorf("reply %x is not truncated to fit", cut)
	}
}

// Stopping the server ends an idle TCP connection at once, not after its idle timeout.
func TestStoppingTheServerEndsIdleTCPConnectionsPromptly(t *testing.T) {
	t.Parallel()

	upstream := startUpstream(t, replyFrom(t, map[string][]dnsmessage.Resource{
		"www.example./A": {resourceA(t, "www.example.", "192.0.2.10", 60)},
	}), nil)
	handler := forwardingHandler(t, upstream)

	srv := newDNSServer("tcp", "127.0.0.1:0", handler)
	srv.firstRead, srv.idle = 30*time.Second, 30*time.Second

	errCh := make(chan error, 1)
	srv.serve(errCh, handler.opts)
	<-srv.started

	srv.mu.Lock()
	addr := srv.tcp.Addr().String()
	srv.mu.Unlock()

	conn := dialServer(t, "tcp", addr)

	frame, err := frameTCP(queryPacket(t, "www.example.", typeA, 0))
	if err != nil {
		t.Fatal(err)
	}

	_, err = conn.Write(frame)
	if err != nil {
		t.Fatal(err)
	}

	_, err = readFramed(conn)
	if err != nil {
		t.Fatalf("first answer: %v", err)
	}

	start := time.Now()

	srv.stop(t.Context())

	if waited := time.Since(start); waited > 3*time.Second {
		t.Errorf("stop took %v with an idle connection open", waited)
	}

	_, err = readFramed(conn)
	if err == nil {
		t.Error("the idle connection stayed open after stop")
	}
}

// Once a stop begins no read is armed, so a fresh deadline cannot overwrite the
// past one shutdown set to unblock it.
func TestNoReadIsArmedOnceAStopBegins(t *testing.T) {
	t.Parallel()

	client, server := net.Pipe()

	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})

	srv := newDNSServer("tcp", "127.0.0.1:0", forwardingHandler(t, "127.0.0.1:9"))
	if !srv.armRead(server, time.Minute) {
		t.Fatal("a running server refused to arm a read")
	}

	srv.shutdown()

	if srv.armRead(server, time.Minute) {
		t.Error("a read was armed after the stop began")
	}
}

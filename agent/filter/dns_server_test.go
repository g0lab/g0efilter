//nolint:testpackage // Drives the unexported DNS server and upstream client.
package filter

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// forwardingHandler forwards every name to upstream with a short timeout.
func forwardingHandler(t *testing.T, upstream string) *dnsHandler {
	t.Helper()

	handler := createDNSHandler(patternRules([]string{"*.example", "example"}), Options{DialTimeout: 800})
	handler.upstreams = []string{upstream}

	return handler
}

func withID(msg []byte, id uint16) []byte {
	out := append([]byte(nil), msg...)
	binary.BigEndian.PutUint16(out, id)

	return out
}

// spoofedReplies are datagrams an attacker who guessed the port might send first.
func spoofedReplies() map[string]func(t *testing.T, query []byte) []byte {
	return map[string]func(t *testing.T, query []byte) []byte{
		"wrong ID": func(t *testing.T, query []byte) []byte {
			t.Helper()

			genuine := replyTo(t, query, resourceA(t, "www.example.", "192.0.2.66", 60))

			return withID(genuine, be16(query, 0)+1)
		},
		"wrong question": func(t *testing.T, query []byte) []byte {
			t.Helper()

			other := queryPacket(t, "evil.example.", typeA, 0)

			return withID(replyTo(t, other, resourceA(t, "evil.example.", "192.0.2.66", 60)), be16(query, 0))
		},
		"a query, not a reply": func(_ *testing.T, query []byte) []byte {
			return query
		},
		"garbage": func(_ *testing.T, query []byte) []byte {
			return append(query[:2:2], 0x81, 0x80, 0, 1, 0, 1)
		},
	}
}

// SECURITY: spoofed datagrams that reach the socket must not end the wait for the real answer.
func TestSpoofedUpstreamRepliesAreIgnoredAndTheRealOneAccepted(t *testing.T) {
	t.Parallel()

	spoofs := spoofedReplies()

	for name, spoof := range spoofs {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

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

				query := append([]byte(nil), buf[:n]...)
				_, _ = pc.WriteTo(spoof(t, query), from)
				_, _ = pc.WriteTo(replyTo(t, query, resourceA(t, "www.example.", "192.0.2.10", 60)), from)
			}()

			reply, err := forwardingHandler(t, pc.LocalAddr().String()).forward(newQuery(t, "www.example.", typeA), workload)
			if err != nil {
				t.Fatalf("forward: %v", err)
			}

			if ips := replyIPs(reply); len(ips) != 1 || ips[0] != "192.0.2.10" {
				t.Errorf("accepted %v, want the real answer 192.0.2.10", ips)
			}
		})
	}
}

// SECURITY: the forward socket is connected, so a datagram from any other address is dropped.
func TestAReplyFromAnotherAddressIsNeverAccepted(t *testing.T) {
	t.Parallel()

	var lc net.ListenConfig

	upstream, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	impostor, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		_ = upstream.Close()
		_ = impostor.Close()
	})

	go func() {
		buf := make([]byte, dnsMaxMsgSize)

		n, from, err := upstream.ReadFrom(buf)
		if err != nil {
			return
		}

		_, _ = impostor.WriteTo(replyTo(t, buf[:n], resourceA(t, "www.example.", "192.0.2.66", 60)), from)
	}()

	reply, err := forwardingHandler(t, upstream.LocalAddr().String()).forward(newQuery(t, "www.example.", typeA), workload)
	if err == nil {
		ips := replyIPs(reply)
		t.Fatalf("accepted %v from an address the query never went to", ips)
	}
}

// recordingUpstream answers every query empty and reports each one's ID and source port.
func recordingUpstream(t *testing.T) (string, <-chan uint16, <-chan int) {
	t.Helper()

	ids := make(chan uint16, 8)
	ports := make(chan int, 8)

	var lc net.ListenConfig

	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = pc.Close() })

	go func() {
		buf := make([]byte, dnsMaxMsgSize)

		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}

			ids <- be16(buf, 0)

			ports <- from.(*net.UDPAddr).Port //nolint:forcetypeassert // a UDP socket

			_, _ = pc.WriteTo(replyTo(t, buf[:n]), from)
		}
	}()

	return pc.LocalAddr().String(), ids, ports
}

// Every forward gets its own random ID and source port.
func TestForwardsUseFreshIDsAndPorts(t *testing.T) {
	t.Parallel()

	upstream, ids, ports := recordingUpstream(t)
	handler := forwardingHandler(t, upstream)
	query := newQuery(t, "www.example.", typeA)

	seenIDs, seenPorts := map[uint16]bool{}, map[int]bool{}

	for range 8 {
		_, err := handler.forward(query, workload)
		if err != nil {
			t.Fatalf("forward: %v", err)
		}

		seenIDs[<-ids] = true
		seenPorts[<-ports] = true
	}

	if len(seenIDs) < 2 || len(seenPorts) < 2 {
		t.Errorf("8 forwards used %d IDs and %d ports", len(seenIDs), len(seenPorts))
	}

	for port := range seenPorts {
		if port < 61000 || port > 64999 {
			t.Errorf("forward used port %d outside the pinned range", port)
		}
	}
}

func TestATruncatedUDPReplyIsRetriedOverTCP(t *testing.T) {
	t.Parallel()

	truncated := func(query []byte) []byte {
		reply := replyTo(t, query)
		binary.BigEndian.PutUint16(reply[2:], be16(reply, 2)|flagTC)

		return reply
	}
	full := func(query []byte) []byte {
		return replyTo(t, query, resourceA(t, "www.example.", "192.0.2.10", 60))
	}

	handler := forwardingHandler(t, startUpstream(t, truncated, full))

	reply, err := handler.forward(newQuery(t, "www.example.", typeA), workload)
	if err != nil {
		t.Fatalf("forward: %v", err)
	}

	if ips := replyIPs(reply); len(ips) != 1 || ips[0] != "192.0.2.10" {
		t.Errorf("got %v, want the TCP answer", ips)
	}
}

// A UDP reply bigger than the client takes is fetched over TCP rather than read cut short.
func TestAnOversizedUDPReplyIsRetriedOverTCP(t *testing.T) {
	t.Parallel()

	big := func(query []byte) []byte {
		answers := make([]dnsmessage.Resource, 0, 60)
		for range 60 {
			answers = append(answers, resourceA(t, "www.example.", "192.0.2.66", 60))
		}

		return replyTo(t, query, answers...)
	}
	full := func(query []byte) []byte {
		return replyTo(t, query, resourceA(t, "www.example.", "192.0.2.10", 60))
	}

	reply, err := forwardingHandler(t, startUpstream(t, big, full)).forward(newQuery(t, "www.example.", typeA), workload)
	if err != nil {
		t.Fatalf("forward: %v", err)
	}

	if ips := replyIPs(reply); len(ips) != 1 || ips[0] != "192.0.2.10" {
		t.Errorf("got %d addresses, want the one TCP answer", len(ips))
	}
}

// The client gets the upstream's own bytes, compression and all, under its own ID,
// and nothing the upstream sent after the last record.
func TestAnAllowedReplyIsRelayedByteForByte(t *testing.T) {
	t.Parallel()

	var sent atomic.Value

	upstream := startUpstream(t, func(query []byte) []byte {
		reply := replyTo(t, query,
			resourceCNAME(t, "www.example.", "cdn.www.example.", 60),
			resourceA(t, "cdn.www.example.", "192.0.2.10", 60))
		sent.Store(reply)

		return append(reply, 0xde, 0xad)
	}, nil)

	handler := forwardingHandler(t, upstream)
	query := newQuery(t, "www.example.", typeA)
	w := &mockDNSResponseWriter{}

	handler.handle(w, query)

	got := w.responses[0].wire(dnsMinUDPSize)
	want, _ := sent.Load().([]byte)

	if be16(got, 0) != query.id || !bytes.Equal(got[2:], want[2:]) {
		t.Errorf("relayed %x, want the upstream's %x under ID %d", got, want, query.id)
	}
}

// startServer runs one transport of the proxy on a loopback port and returns its address.
func startServer(t *testing.T, proto string, handler *dnsHandler, tune func(*dnsServer)) string {
	t.Helper()

	srv := newDNSServer(proto, "127.0.0.1:0", handler)
	if tune != nil {
		tune(srv)
	}

	errCh := make(chan error, 1)
	srv.serve(errCh, handler.opts)

	select {
	case <-srv.started:
	case err := <-errCh:
		t.Fatalf("serve: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("server never started")
	}

	t.Cleanup(func() { srv.stop(context.Background()) })

	srv.mu.Lock()
	defer srv.mu.Unlock()

	if proto == "tcp" {
		return srv.tcp.Addr().String()
	}

	return srv.udp.LocalAddr().String()
}

func dialServer(t *testing.T, proto, addr string) net.Conn {
	t.Helper()

	var d net.Dialer

	conn, err := d.DialContext(t.Context(), proto, addr)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}

	t.Cleanup(func() { _ = conn.Close() })

	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))

	return conn
}

func manyAnswers(t *testing.T, name string, count int) func([]byte) []byte {
	t.Helper()

	return func(query []byte) []byte {
		answers := make([]dnsmessage.Resource, 0, count)
		for i := range count {
			answers = append(answers, resourceA(t, name, "192.0.2."+strconv.Itoa(i%250+1), 60))
		}

		return replyTo(t, query, answers...)
	}
}

// A UDP client gets no more than it advertised: past 512 octets without EDNS0 the
// reply is cut to its question with TC set; with a big enough EDNS0 size it is whole.
func TestUDPRepliesFitTheClientsAdvertisedSize(t *testing.T) {
	t.Parallel()

	upstream := startUpstream(t, manyAnswers(t, "big.example.", 40), manyAnswers(t, "big.example.", 40))
	addr := startServer(t, "udp", forwardingHandler(t, upstream), nil)

	for size, wantAnswers := range map[uint16]int{0: 0, 4096: 40} {
		conn := dialServer(t, "udp", addr)

		_, err := conn.Write(queryPacket(t, "big.example.", typeA, size))
		if err != nil {
			t.Fatal(err)
		}

		buf := make([]byte, dnsMaxMsgSize)

		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("EDNS0 %d: read: %v", size, err)
		}

		reply := unpackMessage(t, buf[:n])
		if len(reply.Answers) != wantAnswers || reply.Truncated != (wantAnswers == 0) {
			t.Errorf("EDNS0 %d: %d answers truncated=%v in %d octets", size, len(reply.Answers), reply.Truncated, n)
		}

		if size == 0 && n > dnsMinUDPSize {
			t.Errorf("sent %d octets to a client that takes 512", n)
		}
	}
}

func TestTCPQueriesAreAnsweredAcrossPartialReadsAndInOrder(t *testing.T) {
	t.Parallel()

	upstream := startUpstream(t, replyFrom(t, map[string][]dnsmessage.Resource{
		"one.example./A": {resourceA(t, "one.example.", "192.0.2.1", 60)},
		"two.example./A": {resourceA(t, "two.example.", "192.0.2.2", 60)},
	}), nil)
	addr := startServer(t, "tcp", forwardingHandler(t, upstream), nil)

	t.Run("a query sent one octet at a time", func(t *testing.T) {
		t.Parallel()

		conn := dialServer(t, "tcp", addr)
		query := queryPacket(t, "one.example.", typeA, 0)

		frame := binary.BigEndian.AppendUint16(nil, uint16(len(query))) //nolint:gosec // a small query

		for _, b := range append(frame, query...) {
			_, err := conn.Write([]byte{b})
			if err != nil {
				t.Fatal(err)
			}
		}

		reply, err := readFramed(conn)
		if err != nil || len(unpackMessage(t, reply).Answers) != 1 {
			t.Fatalf("reply %x, %v", reply, err)
		}
	})

	t.Run("two queries in one write", func(t *testing.T) {
		t.Parallel()

		conn := dialServer(t, "tcp", addr)

		var frames []byte

		for _, name := range []string{"one.example.", "two.example."} {
			query := queryPacket(t, name, typeA, 0)
			frames = binary.BigEndian.AppendUint16(frames, uint16(len(query))) //nolint:gosec // a small query
			frames = append(frames, query...)
		}

		_, err := conn.Write(frames)
		if err != nil {
			t.Fatal(err)
		}

		for _, want := range []string{"one.example.", "two.example."} {
			reply, err := readFramed(conn)
			if err != nil {
				t.Fatalf("read %s: %v", want, err)
			}

			if got := unpackMessage(t, reply).Questions[0].Name.String(); got != want {
				t.Errorf("reply for %s, want %s", got, want)
			}
		}
	})
}

// SECURITY: a connection that stalls or frames badly gives its slot back promptly.
func TestTCPClientsThatStallOrFrameBadlyAreDisconnected(t *testing.T) {
	t.Parallel()

	handler := forwardingHandler(t, "127.0.0.1:9")
	addr := startServer(t, "tcp", handler, func(s *dnsServer) {
		s.firstRead = 200 * time.Millisecond
		s.idle = 200 * time.Millisecond
	})

	cases := map[string][]byte{
		"silent after connecting":           nil,
		"a length prefix promising 60000":   {0xea, 0x60, 1, 2, 3},
		"half a length prefix":              {0x00},
		"a zero-length message":             {0x00, 0x00},
		"a message shorter than its header": {0x00, 0x03, 1, 2, 3},
	}

	for name, sent := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			conn := dialServer(t, "tcp", addr)

			_, err := conn.Write(sent)
			if err != nil {
				t.Fatal(err)
			}

			start := time.Now()

			_, err = io.ReadAll(conn)
			if err != nil {
				t.Fatalf("connection was not closed: %v", err)
			}

			if waited := time.Since(start); waited > 3*time.Second {
				t.Errorf("closed after %v, want about the 200ms read deadline", waited)
			}
		})
	}
}

// SECURITY: a flood fills the worker slots and is dropped, not queued without bound.
func TestAQueryFloodIsBoundedByTheWorkerSlots(t *testing.T) {
	t.Parallel()

	var seen atomic.Int32

	upstream := startUpstream(t, func([]byte) []byte {
		seen.Add(1)

		return nil // never answer, so every worker stays busy until its timeout
	}, nil)

	logs := &lockedBuffer{}

	handler := forwardingHandler(t, upstream)
	handler.opts.Logger = slog.New(slog.NewJSONHandler(logs, nil))

	addr := startServer(t, "udp", handler, func(s *dnsServer) { s.slots = make(chan struct{}, 2) })
	conn := dialServer(t, "udp", addr)

	for range 20 {
		_, err := conn.Write(queryPacket(t, "www.example.", typeA, 0))
		if err != nil {
			t.Fatal(err)
		}
	}

	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(logs.String(), "dns.overloaded") && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}

	if !strings.Contains(logs.String(), "dns.overloaded") {
		t.Fatal("a flood past the worker slots was not reported")
	}

	// Each of the two workers forwards at most twice: its query and one retry.
	if got := seen.Load(); got > 4 {
		t.Errorf("the upstream saw %d queries from 2 workers", got)
	}
}

// lockedBuffer is a log sink the server's workers and the test can share.
type lockedBuffer struct {
	buf bytes.Buffer
	mu  sync.Mutex
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p) //nolint:wrapcheck // bytes.Buffer never fails
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.String()
}

// Junk gets no reply that could amplify an attack, and a malformed query gets FORMERR.
func TestTheServerIgnoresJunkAndAnswersMalformedQueries(t *testing.T) {
	t.Parallel()

	addr := startServer(t, "udp", forwardingHandler(t, "127.0.0.1:9"), nil)
	conn := dialServer(t, "udp", addr)

	_, err := conn.Write([]byte{1, 2, 3})
	if err != nil {
		t.Fatal(err)
	}

	_, err = conn.Write(append(header(77, flagRD, 2, 0, 0, 0), 1, 'a', 0, 0, 1, 0, 1))
	if err != nil {
		t.Fatal(err)
	}

	buf := make([]byte, dnsMaxMsgSize)

	n, err := conn.Read(buf)
	if err != nil {
		t.Fatalf("read: %v", err)
	}

	if be16(buf, 0) != 77 || be16(buf[:n], 2)&rcodeMask != rcodeFormatError {
		t.Errorf("reply %x, want FORMERR for query 77 and nothing for the junk", buf[:n])
	}
}

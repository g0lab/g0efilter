//nolint:testpackage // drives the unexported keep-alive stream filter
package filter

import (
	"bufio"
	"bytes"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

const streamAllowed = "allowed.example"

// streamAddrs gives the fake conns a TCP peer, so source logging has an address.
type streamAddrs struct{}

func (streamAddrs) LocalAddr() net.Addr              { return streamTCPAddr("192.0.2.1:80") }
func (streamAddrs) RemoteAddr() net.Addr             { return streamTCPAddr("192.0.2.9:40000") }
func (streamAddrs) SetDeadline(time.Time) error      { return nil }
func (streamAddrs) SetReadDeadline(time.Time) error  { return nil }
func (streamAddrs) SetWriteDeadline(time.Time) error { return nil }

func streamTCPAddr(s string) net.Addr { return net.TCPAddrFromAddrPort(netip.MustParseAddrPort(s)) }

// streamClient sends the fuzzed bytes and discards whatever the proxy relays back.
type streamClient struct {
	streamAddrs

	r io.Reader
}

func (c *streamClient) Read(p []byte) (int, error)  { return c.r.Read(p) } //nolint:wrapcheck // test double
func (c *streamClient) Write(p []byte) (int, error) { return len(p), nil }
func (c *streamClient) Close() error                { return nil }

// streamBackend records what the proxy forwards and never answers, so no upgrade
// is ever accepted and nothing waits on a response.
type streamBackend struct {
	streamAddrs

	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *streamBackend) Read([]byte) (int, error) { return 0, io.EOF }
func (b *streamBackend) Close() error             { return nil }

func (b *streamBackend) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.buf.Write(p) //nolint:wrapcheck // bytes.Buffer never fails
}

func (b *streamBackend) bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()

	return bytes.Clone(b.buf.Bytes())
}

// serverAuthority is the host a server routes a request by: RFC 9112 has it take an
// absolute-form target's authority over the Host header, as net/http does.
func serverAuthority(req *http.Request) string {
	host := req.Host

	h, _, err := net.SplitHostPort(host)
	if err == nil {
		host = h
	}

	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// firstUnauthorizedRequest frames the stream as a net/http server would and returns
// the offset of the first request whose authority the allowlist does not name.
func firstUnauthorizedRequest(data []byte) (int, string, bool) {
	src := bytes.NewReader(data)
	br := bufio.NewReader(src)

	for {
		start := len(data) - src.Len() - br.Buffered()

		req, err := http.ReadRequest(br)
		if err != nil {
			return 0, "", false
		}

		if serverAuthority(req) != streamAllowed {
			return start, req.Host, true
		}

		_, err = io.Copy(io.Discard, req.Body)
		if err != nil {
			return 0, "", false
		}
	}
}

func httpStreamSeeds(f *testing.F) {
	f.Helper()

	const allowedGet = "GET / HTTP/1.1\r\nHost: allowed.example\r\n\r\n"

	const otherGet = "GET / HTTP/1.1\r\nHost: other.example\r\n\r\n"

	for _, seed := range []string{
		allowedGet + allowedGet,
		allowedGet + otherGet,
		"POST / HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"0\r\n\r\n" + otherGet,
		"POST / HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\nContent-Length: 40\r\n\r\n" +
			"0\r\n\r\n" + otherGet,
		"POST / HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 0\r\nContent-Length: 40\r\n\r\n" + otherGet,
		"POST / HTTP/1.1\r\nHost: allowed.example\r\nContent-Length: 40\r\n\r\n" + otherGet,
		"POST / HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"0004\r\ndata\r\n0\r\n\r\n" + otherGet,
		"POST / HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"+4\r\ndata\r\n0\r\n\r\n" + otherGet,
		"POST / HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"ffffffffffffffffff\r\n" + otherGet,
		"POST / HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"4;ext=\"a;b\"\r\ndata\r\n0\r\nX-Trailer: t\r\n\r\n" + otherGet,
		"POST / HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked\r\n\r\n" +
			"4\ndata\n0\n\n" + otherGet,
		"POST / HTTP/1.1\r\nHost: allowed.example\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n" + otherGet,
		"GET / HTTP/1.1\r\nHost: allowed.example\r\nX-Folded: a\r\n b\r\n\r\n" + otherGet,
		"GET / HTTP/1.1\nHost: allowed.example\n\nGET / HTTP/1.1\nHost: other.example\n\n",
		"GET http://other.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
		allowedGet + "GET http://other.example/ HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
		"CONNECT other.example:443 HTTP/1.1\r\nHost: allowed.example\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: allowed.example\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n" + otherGet,
		"GET / HTTP/1.0\r\nHost: allowed.example\r\nContent-Length: 3\r\n\r\nabc" + otherGet,
		"GET / HTTP/1.1\r\nHost: allowed.example:80\r\n\r\nGET / HTTP/1.1\r\nHost: ALLOWED.example.\r\n\r\n" + otherGet,
		"GET / HTTP/1.1\r\nHost: allowed.example\r\nHost: other.example\r\n\r\n",
	} {
		f.Add([]byte(seed))
	}
}

// The proxy's request boundaries must agree with a server's, or bytes it copied as
// a body arrive as a request it never authorized.
func FuzzKeepAliveStreamNeverForwardsAnUnauthorizedRequest(f *testing.F) {
	httpStreamSeeds(f)

	allow := newMatcher([]string{streamAllowed})

	f.Fuzz(func(t *testing.T, data []byte) {
		client := &streamClient{r: bytes.NewReader(data)}

		// handleHTTP's first decision, minus the SO_ORIGINAL_DST lookups a fake conn lacks.
		first, br := parseAndValidateHTTP(client, nil, Options{})

		// A head net/http refuses is refused before any dial, in every enforcing stance.
		for _, opts := range []Options{{}, {DefaultAllow: true}} {
			if first.err != nil && firstRequestVerdict(first, allow, opts) != httpRefuse {
				t.Fatalf("a head net/http refuses (%v) was not refused: %q", first.err, data)
			}
		}

		if firstRequestVerdict(first, allow, Options{}) != httpForward {
			return
		}

		backend := &streamBackend{}

		forwardHTTPRequests(client, backend, first, br, allow, "192.0.2.1:80", Options{})

		forwarded := backend.bytes()
		if !bytes.HasPrefix(data, forwarded) {
			t.Fatalf("forwarded bytes are not a verbatim prefix of the stream\n got: %q\nfrom: %q", forwarded, data)
		}

		start, authority, found := firstUnauthorizedRequest(data)
		if found && len(forwarded) > start {
			t.Fatalf("a server reads a request for %q at offset %d, and the proxy forwarded %d bytes\n"+
				"forwarded: %q\nstream: %q", authority, start, len(forwarded), forwarded, data)
		}
	})
}

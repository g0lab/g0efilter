//nolint:testpackage // drives the unexported response relay
package filter

import (
	"bufio"
	"bytes"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	allowedGet = "GET / HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n"
	deniedGet  = "GET / HTTP/1.1\r\nHost: denied.example.com\r\n\r\n"
)

// refuseBehind pipelines requests and a denied one to an origin that answers and waits
// for the proxy to close; it returns what the client and the origin each received.
func refuseBehind(t *testing.T, requests, answer string) (string, string) {
	t.Helper()

	backendConn, originConn := tcpPair(t)
	proxyConn, clientConn := tcpPair(t)

	received := make(chan string, 1)

	go func() {
		raw, _ := io.ReadAll(clientConn)
		received <- string(raw)
	}()

	reached := make(chan string, 1)

	go func() {
		defer func() { _ = originConn.Close() }()

		obr := bufio.NewReader(originConn)

		var got strings.Builder

		for range strings.Count(requests, "HTTP/1.1\r\n") {
			head, err := readRawHTTPHeadBytes(obr)
			got.Write(head)

			if err != nil {
				break
			}
		}

		_, _ = io.WriteString(originConn, answer)

		rest, _ := io.ReadAll(obr)
		got.Write(rest)

		reached <- got.String()
	}()

	runFilter(t, proxyConn, backendConn, requests+deniedGet)

	return <-received, <-reached
}

func runFilter(t *testing.T, proxyConn, backendConn net.Conn, requests string) {
	t.Helper()

	done := make(chan struct{})

	go func() {
		defer close(done)

		forwardStream(proxyConn, backendConn, bufio.NewReader(strings.NewReader(requests)),
			[]string{"allowed.example.com"}, Options{Logger: slog.New(slog.DiscardHandler)})
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the filter did not close the connection once its answers were relayed")
	}
}

// The refused connection closes once the answers it owes are relayed: waiting for
// more than the framing says would hold it open, and less would lose some.
func TestARefusalClosesOnceEveryAnswerOwedIsRelayed(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ requests, answer string }{
		"a body of known length": {allowedGet, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"},
		"a chunked body with trailers": {
			allowedGet,
			"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX-Trailer: t\r\n\r\n",
		},
		"an answer to HEAD": {
			"HEAD / HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n",
			"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n",
		},
		"no content":   {allowedGet, "HTTP/1.1 204 No Content\r\n\r\n"},
		"not modified": {allowedGet, "HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n"},
		"an interim answer first": {
			allowedGet,
			"HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
		},
		"two answers owed": {
			allowedGet + allowedGet,
			"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\naHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			received, reached := refuseBehind(t, tc.requests, tc.answer)
			if received != tc.answer {
				t.Errorf("the client received %q, want exactly %q", received, tc.answer)
			}

			if reached != tc.requests {
				t.Errorf("the origin received %q, want only %q", reached, tc.requests)
			}
		})
	}
}

// What cannot be framed is still relayed whole, and the refusal then half-closes
// towards the server at once, as it did before responses were framed.
func TestAnAnswerThatCannotBeFramedIsRelayedWhole(t *testing.T) {
	t.Parallel()

	for name, answer := range map[string]string{
		"a body that runs until the server closes": "HTTP/1.1 200 OK\r\n\r\nuntil close",
		"a head that does not parse":               "NOT HTTP\r\n\r\nrest",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			received, _ := refuseBehind(t, allowedGet, answer)
			if received != answer {
				t.Errorf("the client received %q, want %q", received, answer)
			}
		})
	}
}

// countingConn counts the bytes the relay writes towards the client.
type countingConn struct {
	net.Conn

	written atomic.Int64
}

func (c *countingConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.written.Add(int64(n))

	return n, err //nolint:wrapcheck // test double
}

// halfCloseRecorder runs onCloseWrite when the filter half-closes towards the server.
type halfCloseRecorder struct {
	*net.TCPConn

	onCloseWrite func()
}

func (c *halfCloseRecorder) CloseWrite() error {
	c.onCloseWrite()

	return c.TCPConn.CloseWrite() //nolint:wrapcheck // test double
}

// A server may drop what it still owes once it sees a FIN, so a refusal must not
// half-close towards it before the answers to the requests ahead of it are relayed.
func TestARefusalHoldsItsFINUntilTheAnswersAheadOfItAreRelayed(t *testing.T) {
	t.Parallel()

	answer := "HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n" + strings.Repeat("x", 1<<20)

	backendConn, originConn := tcpPair(t)
	proxyConn, clientConn := tcpPair(t)

	go func() { _, _ = io.Copy(io.Discard, clientConn) }()

	go func() {
		defer func() { _ = originConn.Close() }()

		obr := bufio.NewReader(originConn)

		_, err := readRawHTTPHeadBytes(obr)
		if err == nil {
			_, _ = io.WriteString(originConn, answer)
		}

		_, _ = io.Copy(io.Discard, obr)
	}()

	client := &countingConn{Conn: proxyConn}

	var relayedAtFIN atomic.Int64

	relayedAtFIN.Store(-1)

	tcp, ok := backendConn.(*net.TCPConn)
	if !ok {
		t.Fatal("tcpPair gave no TCP conn")
	}

	backend := &halfCloseRecorder{TCPConn: tcp, onCloseWrite: func() {
		relayedAtFIN.CompareAndSwap(-1, client.written.Load())
	}}

	runFilter(t, client, backend, allowedGet+deniedGet)

	if got := relayedAtFIN.Load(); got != int64(len(answer)) {
		t.Errorf("half-closed towards the server having relayed %d of the %d bytes it owed the client", got, len(answer))
	}
}

func settled(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestARefusalWaitsForTheLastAnswerOwed(t *testing.T) {
	t.Parallel()

	p := newPendingResponses()
	p.push(http.MethodGet)
	p.push(http.MethodHead)

	done := p.finish()

	for _, want := range []string{http.MethodGet, http.MethodHead} {
		if settled(done) {
			t.Fatalf("settled with the %s still owed", want)
		}

		if method, ok := p.next(); !ok || method != want {
			t.Fatalf("next = %q, %v; want %s", method, ok, want)
		}

		p.answered()
	}

	if !settled(done) || !p.tracked() {
		t.Error("not settled, or untracked, once every request was answered")
	}
}

func TestPipeliningPastTheBoundStopsTrackingSoARefusalClosesAtOnce(t *testing.T) {
	t.Parallel()

	p := newPendingResponses()
	for range maxPendingResponses + 1 {
		p.push(http.MethodGet)
	}

	if p.tracked() || !settled(p.finish()) {
		t.Error("still tracking past the bound, so a refusal would wait on answers it cannot count")
	}
}

// recordingConn is a client that records what the relay writes to it.
type recordingConn struct {
	streamAddrs

	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *recordingConn) Read([]byte) (int, error) { return 0, io.EOF }
func (c *recordingConn) Close() error             { return nil }

func (c *recordingConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.buf.Write(p) //nolint:wrapcheck // bytes.Buffer never fails
}

// Framing only observes the backend's stream: whatever it sends, framed or not, the
// client must receive byte for byte, and the upgrade verdict must land exactly once.
func FuzzTheRelayDeliversEveryByteTheBackendSends(f *testing.F) {
	for _, seed := range []struct{ methods, stream string }{
		{"G", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"},
		{"GG", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\naHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nb"},
		{"G", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\nX: y\r\n\r\n"},
		{"G", "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nrest"},
		{"H", "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n"},
		{"C", "HTTP/1.1 200 Connection established\r\n\r\nopaque"},
		{"G", "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nopaque"},
		{"G", "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"},
		{"G", "HTTP/1.1 200 OK\r\n\r\nuntil close"},
		{"", "HTTP/1.1 408 Request Timeout\r\nConnection: close\r\n\r\n"},
		{"G", "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab"},
		{"G", "not HTTP at all\r\n\r\n"},
	} {
		f.Add(seed.methods, []byte(seed.stream))
	}

	f.Fuzz(func(t *testing.T, methods string, stream []byte) {
		pending := newPendingResponses()

		for _, m := range []byte(methods[:min(len(methods), maxPendingResponses+2)]) {
			switch m {
			case 'H':
				pending.push(http.MethodHead)
			case 'C':
				pending.push(http.MethodConnect)
			default:
				pending.push(http.MethodGet)
			}
		}

		client := &recordingConn{}
		upgraded := make(chan bool, 1)

		_ = relayResponses(client, &streamClient{r: bytes.NewReader(stream)}, upgraded, pending)

		if got := client.buf.Bytes(); !bytes.Equal(got, stream) {
			t.Fatalf("the client received %q, the backend sent %q", got, stream)
		}

		if len(upgraded) != 1 {
			t.Fatalf("%d upgrade verdicts, want exactly one", len(upgraded))
		}
	})
}

// A backend that never answers must not hold a refused connection open: the drain gives
// up at its limit and closes both sides.
func TestARefusalStopsWaitingForABackendThatNeverAnswers(t *testing.T) {
	t.Parallel()

	backendConn, originConn := tcpPair(t)
	proxyConn, clientConn := tcpPair(t)

	go func() { _, _ = io.Copy(io.Discard, clientConn) }()

	go func() {
		obr := bufio.NewReader(originConn)
		_, _ = readRawHTTPHeadBytes(obr)
		_, _ = io.Copy(io.Discard, obr)
	}()

	t.Cleanup(func() { _ = originConn.Close() })

	done := make(chan struct{})

	go func() {
		defer close(done)

		forwardStream(proxyConn, backendConn, bufio.NewReader(strings.NewReader(allowedGet+deniedGet)),
			[]string{"allowed.example.com"},
			Options{Logger: slog.New(slog.DiscardHandler), drainLimit: 100 * time.Millisecond})
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the refused connection waited past its drain limit for a backend that never answered")
	}
}

func TestTheDrainNeverOutlastsTheConnectionsLifetime(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		opts   Options
		within time.Duration
	}{
		"no lifetime set":               {Options{drainLimit: time.Minute}, time.Minute},
		"a lifetime ending sooner":      {Options{drainLimit: time.Minute, IdleTimeout: 2000}, time.Second},
		"a lifetime ending later":       {Options{drainLimit: time.Second, IdleTimeout: 600000}, time.Second},
		"the default limit, no options": {Options{}, defaultDrainLimit},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			// The connection was accepted a second ago, timed here: a parallel subtest
			// may start long after its parent.
			start := time.Now().Add(-time.Second)

			left := time.Until(drainDeadline(tc.opts, start))
			if left > tc.within || left < tc.within-time.Second {
				t.Errorf("the drain ends in %v, want about %v", left, tc.within)
			}
		})
	}
}

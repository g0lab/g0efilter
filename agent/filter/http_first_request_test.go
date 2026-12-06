//nolint:testpackage // drives the unexported HTTP handler through its test seams
package filter

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// serveFirstRequest runs handleHTTP over real TCP with SO_ORIGINAL_DST and the dial
// replaced, and returns how many times it dialed and what it logged.
func serveFirstRequest(t *testing.T, head string, opts Options) (int32, string) {
	t.Helper()

	proxyConn, clientConn := tcpPair(t)
	backendConn, originConn := tcpPair(t)

	t.Cleanup(func() {
		for _, c := range []net.Conn{proxyConn, clientConn, backendConn, originConn} {
			_ = c.Close()
		}
	})

	var dials atomic.Int32

	logs := &lockedBuffer{}
	opts.Logger = slog.New(slog.NewJSONHandler(logs, nil))
	opts.originalDst = func(*net.TCPConn) (string, error) { return "192.0.2.80:80", nil }
	opts.dial = func(string) (net.Conn, error) {
		dials.Add(1)

		return backendConn, nil
	}

	go func() {
		_, _ = io.Copy(io.Discard, originConn)
		_ = originConn.Close()
	}()

	go func() { _, _ = io.Copy(io.Discard, clientConn) }()

	_, err := io.WriteString(clientConn, head)
	if err != nil {
		t.Fatal(err)
	}

	closeWrite(clientConn)

	done := make(chan struct{})

	go func() {
		defer close(done)

		_ = handleHTTP(proxyConn, newMatcher([]string{"allowed.example"}), opts)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handleHTTP did not return")
	}

	return dials.Load(), logs.String()
}

// A server reads a head as net/http does, so one net/http refuses must never be
// authorized: it is blocked before any dial, though its Host header is allowed.
func TestAHeadNetHTTPRefusesIsRefusedBeforeAnyDial(t *testing.T) {
	t.Parallel()

	refused := map[string]string{
		"two Host headers":      "GET / HTTP/1.1\r\nHost: allowed.example\r\nHost: other.example\r\n\r\n",
		"a header with no name": "GET / HTTP/1.1\r\nHost: allowed.example\r\n: x\r\n\r\n",
		"a line with no colon":  "GET / HTTP/1.1\r\nHost: allowed.example\r\nnot a header\r\n\r\n",
		"no HTTP version":       "GET /\r\nHost: allowed.example\r\n\r\n",
		"a head cut short":      "GET / HTTP/1.1\r\nHost: allowed.example\r\n",
	}

	for name, head := range refused {
		for stance, opts := range map[string]Options{"default-deny": {}, "default-allow": {DefaultAllow: true}} {
			t.Run(name+" under "+stance, func(t *testing.T) {
				t.Parallel()

				dials, logs := serveFirstRequest(t, head, opts)
				if dials != 0 {
					t.Errorf("dialed the backend %d times for a head net/http refuses", dials)
				}

				if !strings.Contains(logs, `"msg":"http.blocked"`) || !strings.Contains(logs, `"reason":"parse-failed"`) {
					t.Errorf("no block with reason parse-failed was logged:\n%s", logs)
				}

				if strings.Contains(logs, `"msg":"http.allowed"`) {
					t.Errorf("an allow was logged for a head that was never forwarded:\n%s", logs)
				}
			})
		}
	}
}

// Audit and learning modes never block, so they still pass such a head on raw; an
// allowed, well-formed head is forwarded in every stance.
func TestOnlyAuditAndLearningPassOnAHeadNetHTTPRefuses(t *testing.T) {
	t.Parallel()

	const twoHosts = "GET / HTTP/1.1\r\nHost: allowed.example\r\nHost: other.example\r\n\r\n"

	const allowed = "GET / HTTP/1.1\r\nHost: allowed.example\r\n\r\n"

	for name, tc := range map[string]struct {
		head string
		opts Options
	}{
		"audit mode":                 {twoHosts, Options{AuditMode: true}},
		"learning mode":              {twoHosts, Options{LearningMode: true}},
		"an allowed head":            {allowed, Options{}},
		"an allowed head, by denial": {allowed, Options{DefaultAllow: true}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if dials, logs := serveFirstRequest(t, tc.head, tc.opts); dials != 1 {
				t.Errorf("dialed %d times, want once:\n%s", dials, logs)
			}
		})
	}
}

// An oversized head cannot be framed or replayed, so it is refused in every mode
// rather than logged as allowed and then dropped.
func TestAnOversizedHeadIsRefusedInEveryMode(t *testing.T) {
	t.Parallel()

	head := "GET / HTTP/1.1\r\nHost: allowed.example\r\nX-Pad: " + strings.Repeat("a", maxHTTPHeadBytes) + "\r\n\r\n"

	for name, opts := range map[string]Options{
		"default-deny": {}, "default-allow": {DefaultAllow: true},
		"audit": {AuditMode: true}, "learning": {LearningMode: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			dials, logs := serveFirstRequest(t, head, opts)
			if dials != 0 || !strings.Contains(logs, `"msg":"http.blocked"`) {
				t.Errorf("dialed %d times for an oversized head:\n%s", dials, logs)
			}
		})
	}
}

// A chunk-size line is capped at net/http's own limit; one longer is refused before
// any of it reaches the backend, and one within it is forwarded verbatim.
func TestAnOversizedChunkLineIsRefusedBeforeAnyOfItIsForwarded(t *testing.T) {
	t.Parallel()

	fits := "4;ext=" + strings.Repeat("x", maxChunkLineBytes-len("4;ext=\r\n")) + "\r\ndata\r\n0\r\n\r\n"

	var forwarded bytes.Buffer

	err := copyRawChunkedBody(&forwarded, bufio.NewReader(strings.NewReader(fits)))
	if err != nil || forwarded.String() != fits {
		t.Fatalf("a chunk line of exactly %d bytes was not forwarded verbatim: %v", maxChunkLineBytes, err)
	}

	forwarded.Reset()

	tooLong := "4;ext=" + strings.Repeat("x", maxChunkLineBytes) + "\r\ndata\r\n0\r\n\r\n"

	err = copyRawChunkedBody(&forwarded, bufio.NewReader(strings.NewReader(tooLong)))
	if !errors.Is(err, errHTTPLineTooLong) || forwarded.Len() != 0 {
		t.Fatalf("an oversized chunk line gave %v and forwarded %d bytes", err, forwarded.Len())
	}
}

// Trailers are capped in total, as a head is: a trailer section beyond the cap is
// refused, and what was forwarded before it stays a verbatim prefix.
func TestOversizedTrailersAreRefused(t *testing.T) {
	t.Parallel()

	line := "X-Trailer: " + strings.Repeat("t", 1000) + "\r\n"
	lines := maxTrailerBytes / len(line)

	fits := "0\r\n" + strings.Repeat(line, lines) + "\r\n"

	var forwarded bytes.Buffer

	err := copyRawChunkedBody(&forwarded, bufio.NewReader(strings.NewReader(fits)))
	if err != nil || forwarded.String() != fits {
		t.Fatalf("trailers within the cap were not forwarded verbatim: %v", err)
	}

	forwarded.Reset()

	tooMany := "0\r\n" + strings.Repeat(line, lines+1) + "\r\n"

	err = copyRawChunkedBody(&forwarded, bufio.NewReader(strings.NewReader(tooMany)))
	if !errors.Is(err, errHTTPLineTooLong) || !strings.HasPrefix(tooMany, forwarded.String()) ||
		forwarded.Len() > len("0\r\n")+maxTrailerBytes {
		t.Fatalf("oversized trailers gave %v after forwarding %d bytes", err, forwarded.Len())
	}
}

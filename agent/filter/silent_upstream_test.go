//nolint:testpackage // drives the unexported proxy paths through their test seams
package filter

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/agent/recovery"
)

const (
	noResponse = "dst_conn_no_response"
	silentErr  = "without sending anything"
)

func reset(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}

	_ = c.Close()
}

// readOnce waits for the proxy's first bytes, so what follows happens after them.
func readOnce(c net.Conn) {
	_, _ = c.Read(make([]byte, 512))
}

func closeUnanswered(c net.Conn) {
	readOnce(c)

	_ = c.Close()
}

func resetUnanswered(c net.Conn) {
	readOnce(c)
	reset(c)
}

func answerThenClose(c net.Conn) {
	readOnce(c)

	_, _ = io.WriteString(c, "x")
	_ = c.Close()
}

func closeAfterTheClient(c net.Conn) {
	_, _ = io.Copy(io.Discard, c)
	_ = c.Close()
}

func waitForEOF(c net.Conn) {
	_, _ = io.Copy(io.Discard, c)
	_ = c.Close()
}

type silentCase struct {
	upstream func(net.Conn)
	client   func(net.Conn)
	want     string // in the warning; empty for none
}

func silentCases() map[string]silentCase {
	return map[string]silentCase{
		"an upstream that closes":             {closeUnanswered, waitForEOF, silentErr},
		"an upstream that resets":             {resetUnanswered, waitForEOF, silentErr},
		"an upstream that answers":            {answerThenClose, waitForEOF, ""},
		"a client that closes before it does": {closeAfterTheClient, func(c net.Conn) { _ = c.Close() }, ""},
		"a client that resets before it does": {closeAfterTheClient, reset, ""},
	}
}

func checkSilentLogs(t *testing.T, logs, component, want string) {
	t.Helper()

	event := `"msg":"` + component + "." + noResponse + `"`

	switch got := strings.Count(logs, event); {
	case want == "" && got != 0:
		t.Errorf("a connection the upstream did not fail was reported:\n%s", logs)
	case want != "" && got != 1:
		t.Errorf("the failure was reported %d times, want once:\n%s", got, logs)
	case want != "" && (!strings.Contains(logs, want) || !strings.Contains(logs, `"host":"allowed.example"`)):
		t.Errorf("the report lacks %q or the host:\n%s", want, logs)
	}
}

func TestAnHTTPSUpstreamThatEndsWithoutSendingAByteIsReported(t *testing.T) {
	t.Parallel()

	for name, tc := range silentCases() {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var lc net.ListenConfig

			ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}

			t.Cleanup(func() { _ = ln.Close() })

			go func() {
				conn, acceptErr := ln.Accept()
				if acceptErr == nil {
					tc.upstream(conn)
				}
			}()

			proxyConn, clientConn := tcpPair(t)
			t.Cleanup(func() { _ = proxyConn.Close() })

			go tc.client(clientConn)

			logs := &lockedBuffer{}
			opts := Options{Logger: slog.New(slog.NewJSONHandler(logs, nil)), DialTimeout: 2000, IdleTimeout: 5000}

			_ = connectAndSpliceHTTPS(proxyConn, bytes.NewBufferString("hello"), ln.Addr().String(), "allowed.example", opts)

			checkSilentLogs(t, logs.String(), componentHTTPS, tc.want)
		})
	}
}

// serveOrigin runs handleHTTP for a client that sends request, with origin as the upstream.
func serveOrigin(t *testing.T, request string, origin, client func(net.Conn), opts Options) string {
	t.Helper()

	proxyConn, clientConn := tcpPair(t)
	backendConn, originConn := tcpPair(t)

	t.Cleanup(func() {
		for _, c := range []net.Conn{proxyConn, clientConn, backendConn, originConn} {
			_ = c.Close()
		}
	})

	logs := &lockedBuffer{}
	opts.Logger = slog.New(slog.NewJSONHandler(logs, nil))
	opts.IdleTimeout = 5000
	opts.originalDst = func(*net.TCPConn) (string, error) { return "192.0.2.80:80", nil }

	if opts.dial == nil {
		opts.dial = func(string) (net.Conn, error) { return backendConn, nil }
	}

	_, err := io.WriteString(clientConn, request)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})

	go func() {
		defer close(done)

		_ = handleHTTP(proxyConn, newMatcher([]string{"allowed.example"}), opts)
	}()

	go origin(originConn)
	go client(clientConn)

	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("handleHTTP did not return")
	}

	return logs.String()
}

const firstGet = "GET / HTTP/1.1\r\nHost: allowed.example\r\n\r\n"

func TestAnHTTPUpstreamThatEndsWithoutSendingAByteIsReported(t *testing.T) {
	t.Parallel()

	cases := silentCases()
	// Over loopback this is a dial failure as often as not, so only a dialed pair shows it.
	cases["an upstream that resets at once"] = silentCase{reset, waitForEOF, silentErr}

	for name, tc := range cases {
		// The request is written before the client acts, so a client's reset would discard it.
		if strings.HasPrefix(name, "a client that resets") {
			continue
		}

		t.Run(name, func(t *testing.T) {
			t.Parallel()

			checkSilentLogs(t, serveOrigin(t, firstGet, tc.upstream, tc.client, Options{}), componentHTTP, tc.want)
		})
	}
}

// Every response is parsed, so a panic there must cost one connection, not the agent.
func TestAPanicInTheResponseRelayIsContained(t *testing.T) {
	t.Parallel()

	backendConn, originConn := tcpPair(t)
	t.Cleanup(func() { _ = backendConn.Close() })

	opts := Options{dial: func(string) (net.Conn, error) { return panicOnReadConn{Conn: backendConn}, nil }}

	logs := serveOrigin(t, firstGet, func(net.Conn) { closeAfterTheClient(originConn) }, waitForEOF, opts)
	if !strings.Contains(logs, recovery.PanicMessage) {
		t.Errorf("the panic was not reported:\n%s", logs)
	}
}

// Audit and learning modes never block, so HTTP/2 without TLS, which the proxy cannot
// frame, passes whole; a mode that enforces still never splices it unchecked.
func TestCleartextHTTP2PassesWholeOnlyInModesThatNeverBlock(t *testing.T) {
	t.Parallel()

	const stream = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + "\x00\x00\x00\x04\x00\x00\x00\x00\x00" + "frames"

	for name, tc := range map[string]struct {
		opts  Options
		whole bool
	}{
		"audit":                       {Options{AuditMode: true}, true},
		"audit under default-allow":   {Options{AuditMode: true, DefaultAllow: true}, true},
		"learning":                    {Options{LearningMode: true}, true},
		"default-allow that enforces": {Options{DefaultAllow: true}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			reached := make(chan string, 1)
			origin := func(c net.Conn) {
				raw, _ := io.ReadAll(c)
				_ = c.Close()

				reached <- string(raw)
			}
			client := func(c net.Conn) {
				closeWrite(c)
				waitForEOF(c)
			}

			serveOrigin(t, stream, origin, client, tc.opts)

			if got := <-reached; (got == stream) != tc.whole {
				t.Errorf("the upstream received %q, the whole stream = %v", got, tc.whole)
			}
		})
	}
}

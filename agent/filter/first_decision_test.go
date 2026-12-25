//nolint:testpackage // drives the unexported connection handlers
package filter

import (
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/agent/policy"
)

type connHandler func(net.Conn, *hostMatcher, Options) error

func sendHTTPHead(t *testing.T, conn net.Conn) {
	t.Helper()

	_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n")
	if err != nil {
		t.Error(err)
	}
}

// sendClientHello ignores the failed handshake: the proxy closes without an answer.
func sendClientHello(t *testing.T, conn net.Conn) {
	t.Helper()

	config := &tls.Config{ServerName: "a.example.com", MinVersion: tls.VersionTLS13}
	_ = tls.Client(conn, config).HandshakeContext(t.Context())
}

// A connection can stay silent for seconds before it names its host, long enough for
// the rule or grant that allowed the host to be withdrawn.
func TestAConnectionIsDecidedByThePolicyInForceWhenItNamesItsHost(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		withdraw func(rules *Rules, replace func())
		want     string
	}{
		"nothing changed":  {func(*Rules, func()) {}, ".allowlist_check allowed=true"},
		"its rule removed": {func(r *Rules, _ func()) { r.Set(nil, nil) }, ".allowlist_check allowed=false"},
		"its grant lapsed": {
			func(r *Rules, _ func()) {
				r.Set(nil, []policy.Grant{grant("tcp/a.example.com:443", time.Now().Add(-time.Second))})
			},
			".allowlist_check allowed=false",
		},
		"the proxy replaced": {func(_ *Rules, replace func()) { replace() }, ".policy_replaced"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := decidedAfter(t, componentHTTP, handleHTTP, sendHTTPHead, tc.withdraw); got != "http"+tc.want {
				t.Errorf("HTTP: decided %q, want %q", got, "http"+tc.want)
			}

			if got := decidedAfter(t, componentHTTPS, handle, sendClientHello, tc.withdraw); got != "https"+tc.want {
				t.Errorf("HTTPS: decided %q, want %q", got, "https"+tc.want)
			}
		})
	}
}

// decidedAfter opens a connection while a.example.com is allowed, runs withdraw, then
// has send name that host, and returns what the proxy decided.
func decidedAfter(
	t *testing.T, component string, handler connHandler,
	send func(*testing.T, net.Conn), withdraw func(*Rules, func()),
) string {
	t.Helper()

	serving, replace := context.WithCancel(t.Context())
	defer replace()

	proxyConn, clientConn := tcpPair(t)
	defer func() { _ = clientConn.Close() }()

	logs := &lockedBuffer{}
	rules := NewRules([]policy.DomainRule{{Pattern: "a.example.com"}}, nil)
	opts := Options{
		Logger:      slog.New(slog.NewTextHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		originalDst: func(*net.TCPConn) (string, error) { return "", io.ErrUnexpectedEOF },
		current:     currentRules(serving, rules),
	}

	dispatchConn(t.Context(), nil, proxyConn, handler, rules, opts, component)
	withdraw(rules, replace)

	_ = clientConn.SetDeadline(time.Now().Add(5 * time.Second))

	send(t, clientConn)

	_, _ = io.Copy(io.Discard, clientConn)

	return decisionLines(logs.String())
}

// decisionLines names what a proxy decided, as EVENT [allowed=BOOL].
func decisionLines(logs string) string {
	var out []string

	for line := range strings.Lines(logs) {
		fields := strings.Fields(line)
		event, verdict := "", ""

		for _, field := range fields {
			if name, ok := strings.CutPrefix(field, "msg="); ok {
				event = name
			}

			if strings.HasPrefix(field, "allowed=") {
				verdict = " " + field
			}
		}

		if strings.HasSuffix(event, ".allowlist_check") || strings.HasSuffix(event, ".policy_replaced") {
			out = append(out, event+verdict)
		}
	}

	return strings.Join(out, ", ")
}

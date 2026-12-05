//nolint:testpackage // Need access to internal implementation details
package filter

import (
	"bytes"
	"context"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// Test constants.
const (
	defaultDNSUpstream = "127.0.0.11:53"
)

func TestServe53(t *testing.T) {
	t.Parallel()

	logger := slog.Default()
	allowedDomains := []string{"example.com", "google.com"}
	options := Options{
		ListenAddr:  "127.0.0.1:0", // Use port 0 to let OS choose
		DialTimeout: 1000,
		IdleTimeout: 5000,
		Logger:      logger,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()

	// Test that Serve53 can start (will likely timeout in test environment)
	err := Serve53(ctx, patternRules(allowedDomains), options)
	// In test environment, we expect this to timeout or fail to bind
	// We're mainly testing that the function doesn't panic
	if err != nil {
		t.Logf("Serve53 failed as expected in test environment: %v", err)
	}
}

func TestCreateDNSHandler(t *testing.T) {
	t.Parallel()

	logger := slog.Default()
	allowedDomains := []string{"example.com", "*.google.com"}
	options := Options{
		DialTimeout: 1000,
		IdleTimeout: 5000,
		Logger:      logger,
	}

	handler := createDNSHandler(patternRules(allowedDomains), options)

	// Verify the matcher honors the expected domains
	for _, host := range []string{"example.com", "mail.google.com"} {
		if !handler.rules.load().allow.allows(host) {
			t.Errorf("Expected allowlist to match %q", host)
		}
	}

	if handler.rules.load().allow.allows("not-allowed.example.org") {
		t.Error("allowlist matched a host it should not")
	}

	// Test handler processing
	t.Run("handle DNS query", func(t *testing.T) {
		t.Parallel()

		msg := newQuery(t, "example.com.", typeA)
		mockWriter := &mockDNSResponseWriter{}

		// Test the handler
		handler.handle(mockWriter, msg)

		// We expect the handler to have processed the request
		t.Logf("Handler processed query for example.com")
	})
}

func TestSetupDNSServers(t *testing.T) {
	t.Parallel()

	logger := slog.Default()
	allowedDomains := []string{"example.com"}
	options := Options{
		ListenAddr:  "127.0.0.1:0",
		DialTimeout: 1000,
		IdleTimeout: 5000,
		Logger:      logger,
	}

	handler := createDNSHandler(patternRules(allowedDomains), options)

	// Test server setup
	udpServer, tcpServer := setupDNSServers(options.ListenAddr, handler)

	if udpServer == nil {
		t.Error("Expected non-nil UDP server")

		return
	}

	if tcpServer == nil {
		t.Error("Expected non-nil TCP server")

		return
	}

	if udpServer.proto != "udp" {
		t.Errorf("Expected UDP server, got %s", udpServer.proto)
	}

	if tcpServer.proto != "tcp" {
		t.Errorf("Expected TCP server, got %s", tcpServer.proto)
	}
}

//nolint:paralleltest // Cannot use t.Parallel() due to environment variable modifications
func TestDefaultUpstreamsFromEnv(t *testing.T) {
	//nolint:paralleltest // Cannot use t.Parallel() due to environment variable modifications
	t.Run("basic cases", func(t *testing.T) {
		testDefaultUpstreamsBasicCases(t)
	})

	//nolint:paralleltest // Cannot use t.Parallel() due to environment variable modifications
	t.Run("edge cases", func(t *testing.T) {
		testDefaultUpstreamsEdgeCases(t)
	})
}

func testDefaultUpstreamsBasicCases(t *testing.T) {
	t.Helper()

	t.Run("no environment variable", func(t *testing.T) {
		_ = os.Unsetenv("DNS_UPSTREAMS")

		upstreams := defaultUpstreamsFromEnv()
		if len(upstreams) != 1 || upstreams[0] != defaultDNSUpstream {
			t.Errorf("Expected [%s], got %v", defaultDNSUpstream, upstreams)
		}
	})

	t.Run("single upstream", func(t *testing.T) {
		t.Setenv("DNS_UPSTREAMS", "8.8.8.8:53")

		upstreams := defaultUpstreamsFromEnv()

		expected := []string{"8.8.8.8:53"}
		if len(upstreams) != 1 || len(expected) < 1 || upstreams[0] != expected[0] {
			t.Errorf("Expected %v, got %v", expected, upstreams)
		}
	})

	t.Run("multiple upstreams", func(t *testing.T) {
		t.Setenv("DNS_UPSTREAMS", "8.8.8.8:53,1.1.1.1:53,9.9.9.9:53")

		upstreams := defaultUpstreamsFromEnv()

		expected := []string{"8.8.8.8:53", "1.1.1.1:53", "9.9.9.9:53"}
		if len(upstreams) != len(expected) {
			t.Errorf("Expected %d upstreams, got %d", len(expected), len(upstreams))
		}

		for i, exp := range expected {
			if i >= len(upstreams) || upstreams[i] != exp {
				t.Errorf("Expected upstream[%d] = %s, got %s", i, exp, upstreams[i])
			}
		}
	})
}

func testDefaultUpstreamsEdgeCases(t *testing.T) {
	t.Helper()

	t.Run("spaces and empty values", func(t *testing.T) {
		t.Setenv("DNS_UPSTREAMS", " 8.8.8.8:53 , , 1.1.1.1:53 ")

		upstreams := defaultUpstreamsFromEnv()

		expected := []string{"8.8.8.8:53", "1.1.1.1:53"}
		if len(upstreams) != len(expected) {
			t.Errorf("Expected %d upstreams, got %d", len(expected), len(upstreams))
		}
	})

	t.Run("empty variable", func(t *testing.T) {
		t.Setenv("DNS_UPSTREAMS", "   ")

		upstreams := defaultUpstreamsFromEnv()
		if len(upstreams) != 1 || upstreams[0] != defaultDNSUpstream {
			t.Errorf("Expected [%s], got %v", defaultDNSUpstream, upstreams)
		}
	})
}

func TestParseRemoteAddr(t *testing.T) {
	t.Parallel()

	handler := &dnsHandler{}

	tests := []struct {
		name       string
		addr       net.Addr
		expectIP   string
		expectPort int
	}{
		{
			name:       "Valid UDP address",
			addr:       &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
			expectIP:   "192.168.1.1",
			expectPort: 12345,
		},
		{
			name:       "Valid TCP address",
			addr:       &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 54321},
			expectIP:   "10.0.0.1",
			expectPort: 54321,
		},
		{
			name:       "IPv6 UDP address",
			addr:       &net.UDPAddr{IP: net.IPv6loopback, Port: 8080},
			expectIP:   "::1",
			expectPort: 8080,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			mockWriter := &mockDNSResponseWriter{remoteAddr: tt.addr}
			ip, port := handler.parseRemoteAddr(mockWriter)

			if ip != tt.expectIP {
				t.Errorf("Expected IP %s, got %s", tt.expectIP, ip)
			}

			if port != tt.expectPort {
				t.Errorf("Expected port %d, got %d", tt.expectPort, port)
			}
		})
	}
}

func TestHandlerRespondWithError(t *testing.T) {
	t.Parallel()

	handler := &dnsHandler{}

	request := newQuery(t, "example.com.", typeA)
	request.id = 12345

	mockWriter := &mockDNSResponseWriter{}

	handler.respondWithError(mockWriter, request, rcodeNameError)

	if len(mockWriter.responses) != 1 {
		t.Fatalf("Expected 1 response, got %d", len(mockWriter.responses))
	}

	response := mockWriter.firstReply(t)
	if response.RCode != dnsmessage.RCodeNameError {
		t.Errorf("Expected NXDOMAIN, got rcode %v", response.RCode)
	}

	if response.ID != request.id {
		t.Errorf("Expected response ID %d, got %d", request.id, response.ID)
	}

	if !response.Response {
		t.Error("Expected response flag to be set")
	}
}

func TestDNSServerSetup(t *testing.T) {
	t.Parallel()

	handler := &dnsHandler{}

	// Test server setup without actually starting them
	udpServer, tcpServer := setupDNSServers("127.0.0.1:0", handler)

	if udpServer == nil {
		t.Error("Expected non-nil UDP server")
	}

	if tcpServer == nil {
		t.Error("Expected non-nil TCP server")
	}

	if udpServer != nil && udpServer.proto != "udp" {
		t.Errorf("Expected UDP server, got %s", udpServer.proto)
	}

	if tcpServer != nil && tcpServer.proto != "tcp" {
		t.Errorf("Expected TCP server, got %s", tcpServer.proto)
	}
}

func TestTypeString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		qtype    uint16
		expected string
	}{
		{typeA, "A"},
		{typeAAAA, "AAAA"},
		{typeMX, "MX"},
		{typeCNAME, "CNAME"},
		{typeTXT, "TXT"},
		{typeNS, "NS"},
		{typeSRV, "SRV"},
		{65, "TYPEHTTPS"},
		{999, "TYPE"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			t.Parallel()

			result := typeString(tt.qtype)
			if result != tt.expected {
				t.Errorf("typeString(%d) = %s, want %s", tt.qtype, result, tt.expected)
			}
		})
	}

	// Test unknown type separately
	t.Run("unknown_type", func(t *testing.T) {
		t.Parallel()

		result := typeString(999)
		if !strings.HasPrefix(result, "TYPE") {
			t.Errorf("typeString(999) = %s, want to start with TYPE", result)
		}
	})
}

func TestRcodeString(t *testing.T) {
	t.Parallel()

	tests := []struct {
		rcode    int
		expected string
	}{
		{rcodeSuccess, "NOERROR"},
		{rcodeFormatError, "FORMERR"},
		{rcodeServerFailure, "SERVFAIL"},
		{rcodeNameError, "NXDOMAIN"},
		{rcodeNotImplemented, "NOTIMP"},
		{rcodeRefused, "REFUSED"},
		{16, "RCODEBADSIG"},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			t.Parallel()

			result := rcodeString(tt.rcode)
			if result != tt.expected {
				t.Errorf("rcodeString(%d) = %s, want %s", tt.rcode, result, tt.expected)
			}
		})
	}

	// Test unknown rcode separately
	t.Run("unknown_rcode", func(t *testing.T) {
		t.Parallel()

		result := rcodeString(999)
		if !strings.HasPrefix(result, "RCODE") {
			t.Errorf("rcodeString(999) = %s, want to start with RCODE", result)
		}
	})
}

// Test functions with 0% coverage from dns_filter.go.
func TestBlockedEnforcedType(t *testing.T) {
	t.Parallel()

	logger := slog.Default()
	allowedDomains := []string{"allowed.com"}
	options := Options{
		DialTimeout: 1000,
		IdleTimeout: 5000,
		Logger:      logger,
	}

	handler := createDNSHandler(patternRules(allowedDomains), options)

	tests := []struct {
		name     string
		qtype    uint16
		expected string
	}{
		{"A record", typeA, "blocked A query should return 0.0.0.0"},
		{"AAAA record", typeAAAA, "blocked AAAA query should return ::"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			testBlockedEnforcedTypeCase(t, handler, logger, tt.qtype, tt.name, tt.expected)
		})
	}
}

func testBlockedEnforcedTypeCase(
	t *testing.T, handler *dnsHandler, logger *slog.Logger, qtype uint16, name, expected string,
) {
	t.Helper()
	msg := newQuery(t, "blocked.com.", qtype)
	mockWriter := &mockDNSResponseWriter{}

	// Test handleBlockedEnforcedType
	handler.handleBlockedEnforcedType(
		logger,
		mockWriter,
		msg,
		"blocked.com",
		qtype,
		"192.168.1.1",
		12345,
		"test-flow-id",
	)

	validateBlockedEnforcedResponse(t, mockWriter, qtype, name, expected)
}

func validateBlockedEnforcedResponse(
	t *testing.T, mockWriter *mockDNSResponseWriter, qtype uint16, name, expected string,
) {
	t.Helper()

	if len(mockWriter.responses) != 1 {
		t.Fatalf("Expected 1 response, got %d", len(mockWriter.responses))
	}

	response := mockWriter.firstReply(t)

	t.Logf("Test case %s: %s", name, expected)

	if len(response.Answers) != 1 || uint16(response.Answers[0].Header.Type) != qtype {
		t.Fatalf("Expected one sinkhole answer of type %d, got %v", qtype, response.Answers)
	}

	switch body := response.Answers[0].Body.(type) {
	case *dnsmessage.AResource:
		if body.A != [4]byte{} {
			t.Errorf("A sinkhole = %v, want 0.0.0.0", body.A)
		}
	case *dnsmessage.AAAAResource:
		if body.AAAA != [16]byte{} {
			t.Errorf("AAAA sinkhole = %v, want ::", body.AAAA)
		}
	}
}

func TestBlockedNonEnforcedType(t *testing.T) {
	t.Parallel()

	logger := slog.Default()
	allowedDomains := []string{"allowed.com"}
	options := Options{
		DialTimeout: 1000,
		IdleTimeout: 5000,
		Logger:      logger,
	}

	handler := createDNSHandler(patternRules(allowedDomains), options)

	msg := newQuery(t, "blocked.com.", typeA)
	mockWriter := &mockDNSResponseWriter{}

	handler.handleBlockedNonEnforcedType(
		logger,
		mockWriter,
		msg,
		"blocked.com",
		typeA,
		"192.168.1.1",
		12345,
		"test-flow-id",
	)

	if len(mockWriter.responses) != 1 {
		t.Fatalf("Expected 1 response, got %d", len(mockWriter.responses))
	}

	if response := mockWriter.firstReply(t); response.RCode != dnsmessage.RCodeNameError {
		t.Errorf("Expected NXDOMAIN, got rcode %v", response.RCode)
	}
}

func TestDNSServerServeAndStop(t *testing.T) {
	t.Parallel()

	for _, proto := range []string{"udp", "tcp"} {
		t.Run(proto, func(t *testing.T) {
			t.Parallel()

			opts := Options{Logger: slog.New(slog.DiscardHandler)}
			handler := createDNSHandler(patternRules([]string{"example.com"}), opts)

			srv := newDNSServer(proto, "127.0.0.1:0", handler)

			errCh := make(chan error, 1)
			srv.serve(errCh, opts)

			select {
			case <-srv.started:
			case err := <-errCh:
				t.Fatalf("serve returned before start: %v", err)
			case <-time.After(2 * time.Second):
				t.Fatal("server never signaled started")
			}

			srv.stop(t.Context())

			select {
			case <-srv.done:
			default:
				t.Fatal("stop returned while the server was still running")
			}
		})
	}
}

func TestHandleAllowedRequest(t *testing.T) {
	t.Parallel()

	logger := slog.Default()
	allowedDomains := []string{"example.com"}
	options := Options{
		DialTimeout: 1000,
		IdleTimeout: 5000,
		Logger:      logger,
	}

	handler := createDNSHandler(patternRules(allowedDomains), options)

	msg := newQuery(t, "example.com.", typeA)
	mockWriter := &mockDNSResponseWriter{}

	handler.handleAllowedRequest(
		logger,
		mockWriter,
		msg,
		"example.com",
		typeA,
		"192.168.1.1",
		12345,
		"test-flow-id",
		handler.rules.load(),
	)

	// Should have attempted to forward the request
	// In test environment without real DNS upstream, we expect it to handle gracefully
	t.Log("handleAllowedRequest executed without panic")
}

func TestEmitSyntheticEvent(t *testing.T) {
	t.Parallel()

	logger := slog.Default()
	allowedDomains := []string{"example.com"}
	options := Options{
		DialTimeout: 1000,
		IdleTimeout: 5000,
		Logger:      logger,
	}

	handler := createDNSHandler(patternRules(allowedDomains), options)

	mockWriter := &mockDNSResponseWriter{
		localAddr:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53},
		remoteAddr: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 1), Port: 12345},
	}

	flowID := handler.emitSyntheticEvent(logger, mockWriter, "192.168.1.1", 12345)

	if flowID == "" {
		t.Error("Expected non-empty flow ID")
	}
}

func TestDNSForward(t *testing.T) {
	t.Parallel()

	logger := slog.Default()
	allowedDomains := []string{"example.com"}
	options := Options{
		DialTimeout: 100,
		IdleTimeout: 500,
		Logger:      logger,
	}

	handler := createDNSHandler(patternRules(allowedDomains), options)

	msg := newQuery(t, "example.com.", typeA)

	// This will likely fail due to no real upstream, but should not panic
	_, err := handler.forward(msg, workload)
	// Error is expected in test environment
	if err != nil {
		t.Logf("DNS forward failed as expected in test environment: %v", err)
	}
}

func TestMarkedDialer(t *testing.T) {
	t.Parallel()

	logger := slog.Default()
	allowedDomains := []string{"example.com"}
	options := Options{
		DialTimeout: 5000,
		IdleTimeout: 30000,
		Logger:      logger,
	}

	handler := createDNSHandler(patternRules(allowedDomains), options)

	dialer := handler.markedDialer()
	if dialer == nil {
		t.Error("Expected non-nil dialer")

		return
	}

	// Should have timeout set
	expectedTimeout := 5 * time.Second
	if dialer.Timeout != expectedTimeout {
		t.Errorf("Expected timeout %v, got %v", expectedTimeout, dialer.Timeout)
	}
}

func TestHandleRefusesInvalidQname(t *testing.T) {
	t.Parallel()

	// Under default-allow an invalid qname must be refused, not treated as an
	// empty host that would sail past the denylist and hardening checks.
	handler := createDNSHandler(patternRules(nil), Options{DefaultAllow: true, DNSHardening: true})

	mockWriter := &mockDNSResponseWriter{}
	handler.handle(mockWriter, newQuery(t, "bad name.example.com.", typeA))

	if len(mockWriter.responses) != 1 {
		t.Fatalf("expected one response, got %d", len(mockWriter.responses))
	}

	if rcode := mockWriter.firstReply(t).RCode; rcode != dnsmessage.RCodeRefused {
		t.Errorf("Rcode = %v, want REFUSED", rcode)
	}
}

func TestDNSBlockedLogsAtWarn(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	handler := createDNSHandler(patternRules(nil), Options{Logger: slog.New(slog.NewJSONHandler(&buf, nil))})

	handler.handle(&mockDNSResponseWriter{}, newQuery(t, "blocked.example.com.", typeA))

	logged := buf.String()
	if !strings.Contains(logged, "dns.blocked") {
		t.Fatalf("expected dns.blocked log, got: %s", logged)
	}

	for line := range strings.SplitSeq(strings.TrimSpace(logged), "\n") {
		if strings.Contains(line, "dns.blocked") && !strings.Contains(line, `"level":"WARN"`) {
			t.Errorf("dns.blocked must log at WARN, got: %s", line)
		}
	}
}

func TestARefusedLookupIsCachedForTheBlockedTTL(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		configured uint32
		want       uint32
	}{
		"unset keeps the default": {0, DefaultBlockedTTL},
		"a short TTL for retries": {2, 2},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			handler := createDNSHandler(patternRules(nil), Options{BlockedTTL: tc.configured})

			for _, qtype := range []uint16{typeA, typeAAAA} {
				w := &mockDNSResponseWriter{}
				handler.handle(w, newQuery(t, "blocked.example.com.", qtype))

				if len(w.responses) != 1 {
					t.Fatalf("%s: got %d replies, want one", typeString(qtype), len(w.responses))
				}

				answers := w.firstReply(t).Answers
				if len(answers) != 1 {
					t.Fatalf("%s: got %v, want one sinkhole answer", typeString(qtype), answers)
				}

				if got := answers[0].Header.TTL; got != tc.want {
					t.Errorf("%s sinkhole TTL = %d, want %d", typeString(qtype), got, tc.want)
				}
			}
		})
	}
}

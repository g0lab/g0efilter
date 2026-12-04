//nolint:testpackage // drives the unexported writers of each component's records
package filter

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/agent/actions"
	"github.com/g0lab/g0efilter/agent/internal/doccheck"
	"github.com/g0lab/g0efilter/agent/logging"
	"golang.org/x/net/dns/dnsmessage"
)

func decisionRecords(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()

	var out []map[string]any

	for line := range strings.SplitSeq(strings.TrimSpace(buf.String()), "\n") {
		var rec map[string]any

		err := json.Unmarshal([]byte(line), &rec)
		if err != nil {
			t.Fatalf("decode decision record %q: %v", line, err)
		}

		out = append(out, rec)
	}

	return out
}

func requireDocumentedFields(t *testing.T, rec map[string]any) {
	t.Helper()

	component, _ := rec["component"].(string)

	fields, err := doccheck.DecisionFields(component)
	if err != nil {
		t.Fatal(err)
	}

	for _, field := range fields {
		if _, ok := rec[field]; !ok {
			t.Errorf("%s %s record lacks documented field %q: %v", component, rec["action"], field, rec)
		}
	}
}

func TestEveryProxyDecisionRecordCarriesTheDocumentedFields(t *testing.T) {
	t.Parallel()

	var buf bytes.Buffer

	lg := logging.New("INFO", io.Discard, logging.WithDecisionWriter(&buf))
	upstream := startTestUpstream(t, map[string][]dnsmessage.Resource{
		"allowed.example.com./A": {resourceA(t, "allowed.example.com.", "192.0.2.10", 300)},
	})

	dnsOpts := Options{Logger: lg, Mode: actions.ModeDNS, DNSUpstreams: []string{upstream}}
	handler := createDNSHandler(patternRules([]string{"allowed.example.com"}), dnsOpts)
	queryA(t, handler, "blocked.example.com")
	queryA(t, handler, "allowed.example.com")

	conn := &mockConn{remoteAddr: &net.TCPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 40000}}
	tcpOpts := Options{Logger: lg, Mode: actions.ModeHTTPS}

	for _, component := range []string{componentHTTPS, componentHTTP} {
		logBlockedConnection(tcpOpts, component, "not-allowlisted", "blocked.example.com", conn, "192.0.2.20", 443)
		logAllowedConnection(tcpOpts, component, "192.0.2.10:443", "allowed.example.com", conn)
	}

	recs := decisionRecords(t, &buf)
	if len(recs) != 6 {
		t.Fatalf("got %d decision records, want 6 (2 dns, 2 https, 2 http)", len(recs))
	}

	for _, rec := range recs {
		requireDocumentedFields(t, rec)

		wantHost := "allowed.example.com"
		if rec["action"] == actions.ActionBlocked {
			wantHost = "blocked.example.com"
		}

		if rec["host"] != wantHost {
			t.Errorf("%s record host = %v, want %s", rec["component"], rec["host"], wantHost)
		}
	}
}

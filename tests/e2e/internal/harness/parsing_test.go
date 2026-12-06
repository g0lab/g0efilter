package harness

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestEventMatcherWildcard(t *testing.T) {
	t.Parallel()

	event := AgentEvent{
		Event:  "dns.blocked",
		Fields: map[string]string{"action": "BLOCKED"},
	}

	if !(EventMatcher{Event: "*", Action: "BLOCKED"}).Matches(event) {
		t.Error("* did not match an arbitrary event name")
	}

	if !(EventMatcher{Event: "dns.*"}).Matches(event) {
		t.Error("trailing wildcard did not match the event prefix")
	}

	if (EventMatcher{Event: "https.*"}).Matches(event) {
		t.Error("unrelated event prefix matched")
	}
}

func TestParseCurlResultAndTarget(t *testing.T) {
	t.Parallel()

	res := parseCurlResult("https://[2001:db8::1]:443/path", ExecResult{
		ExitCode: 0,
		Output:   "noise\nG0E_RESULT http=204 remote_ip=2001:db8::1 total=0.125\n",
	})

	if res.HTTPCode != 204 || res.RemoteIP != "2001:db8::1" || res.TimeTotal != 125*time.Millisecond {
		t.Errorf("parseCurlResult = %+v", res)
	}

	if got := Target(res.URL); got != "2001:db8::1" {
		t.Errorf("Target(%q) = %q", res.URL, got)
	}
}

func TestDecodeNFTSetElement(t *testing.T) {
	t.Parallel()

	raw := json.RawMessage(`{"elem":{"val":{"concat":["1.1.1.1","tcp",443]},"timeout":60000}}`)
	got := decodeSetElement(raw)

	if got.Value != "1.1.1.1 . tcp . 443" || got.Timeout != 60000 {
		t.Errorf("decodeSetElement = %+v", got)
	}
}

func TestStripDockerStreamHeaders(t *testing.T) {
	t.Parallel()

	frame := func(stream byte, payload string) []byte {
		frameBytes := make([]byte, 8+len(payload))
		frameBytes[0] = stream
		binary.BigEndian.PutUint32(frameBytes[4:], uint32(len(payload))) //nolint:gosec // tiny test fixture
		copy(frameBytes[8:], payload)

		return frameBytes
	}

	raw := append(frame(1, "stdout\n"), frame(2, "stderr\n")...)
	if got := stripDockerStreamHeaders(raw); got != "stdout\nstderr\n" {
		t.Errorf("stripDockerStreamHeaders = %q", got)
	}
}

func TestLastJSONLine(t *testing.T) {
	t.Parallel()

	got := lastJSONLine("diagnostic\n{\"first\":1}\nmore\n{\"last\":2}\n")
	if got != `{"last":2}` {
		t.Errorf("lastJSONLine = %q", got)
	}
}

func TestFailureLogSelection(t *testing.T) {
	t.Parallel()

	lines := []string{
		"INF startup",
		"DBG lookup err=expected-miss",
		"WRN dns.blocked",
		"level=error msg=ship_failed",
		"INF shutdown",
	}

	problems := filterProblems(lines)
	want := []string{"level=error msg=ship_failed"}

	if strings.Join(problems, "\n") != strings.Join(want, "\n") {
		t.Errorf("filterProblems = %q, want %q", problems, want)
	}

	recent := withoutLines(lines, problems)
	if strings.Contains(strings.Join(recent, "\n"), "ship_failed") {
		t.Errorf("withoutLines retained a line already shown in the problem summary: %q", recent)
	}
}

func TestCurlTimeoutSecondsRoundsUp(t *testing.T) {
	t.Parallel()

	tests := map[time.Duration]int{
		0:                       1,
		time.Millisecond:        1,
		1500 * time.Millisecond: 2,
		5 * time.Second:         5,
	}

	for timeout, want := range tests {
		if got := curlTimeoutSeconds(timeout); got != want {
			t.Errorf("curlTimeoutSeconds(%s) = %d, want %d", timeout, got, want)
		}
	}
}

func TestParseOTLPRequest(t *testing.T) {
	t.Parallel()

	const body = `{"resourceLogs":[{"resource":{"attributes":[]},"scopeLogs":[{"scope":{"name":"g0efilter"},` +
		`"logRecords":[{"body":{"stringValue":"https.blocked"},"attributes":[` +
		`{"key":"g0efilter.action","value":{"stringValue":"BLOCKED"}},` +
		`{"key":"g0efilter.alert","value":{"boolValue":true}},` +
		`{"key":"g0efilter.https","value":{"stringValue":"denied.g0lab.com"}}]}]}]}]}`

	records, err := parseOTLPRequest("POST /v1/logs " + body)
	if err != nil {
		t.Fatalf("parseOTLPRequest: %v", err)
	}

	if len(records) != 1 || records[0].Body != "https.blocked" ||
		records[0].Attributes["g0efilter.action"] != "BLOCKED" || !records[0].Mentions("denied.g0lab.com") {
		t.Errorf("parseOTLPRequest = %+v", records)
	}

	for _, line := range []string{"GET /v1/logs " + body, "POST /v1/traces " + body, "POST /v1/logs {"} {
		_, err := parseOTLPRequest(line)
		if !errors.Is(err, errUnexpectedExport) {
			t.Errorf("parseOTLPRequest(%.20q) error = %v, want errUnexpectedExport", line, err)
		}
	}
}

func TestMetricValueSumsTheSamplesCarryingEveryLabelAsked(t *testing.T) {
	t.Parallel()

	text := `# HELP g0efilter_denials_total Denied connections, by filter component and reason.
# TYPE g0efilter_denials_total counter
g0efilter_denials_total{component="https",reason="not-allowlisted"} 2
g0efilter_denials_total{component="https",reason="say \"no\", twice"} 3
g0efilter_denials_total{component="dns",reason="not-allowlisted"} 7
g0efilter_up 1
`

	for name, tc := range map[string]struct {
		metric string
		labels map[string]string
		want   float64
		found  bool
	}{
		"one label across series": {"g0efilter_denials_total", map[string]string{"component": "https"}, 5, true},
		"an escaped label value": {
			"g0efilter_denials_total", map[string]string{"reason": `say \"no\", twice`}, 3, true,
		},
		"no label asked":                {"g0efilter_denials_total", nil, 12, true},
		"a series without labels":       {"g0efilter_up", nil, 1, true},
		"a label no series carries":     {"g0efilter_denials_total", map[string]string{"component": "http"}, 0, false},
		"a name only a prefix of":       {"g0efilter_denials", nil, 0, false},
		"the HELP line is not a sample": {"#", nil, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, found := MetricValue(text, tc.metric, tc.labels)
			if got != tc.want || found != tc.found {
				t.Errorf("MetricValue(%s, %v) = %v, %v; want %v, %v", tc.metric, tc.labels, got, found, tc.want, tc.found)
			}
		})
	}
}

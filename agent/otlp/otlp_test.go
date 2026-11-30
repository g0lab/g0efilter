//nolint:testpackage // drives unexported exporter internals such as the queue
package otlp

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func env(vars map[string]string) func(string) string {
	return func(key string) string { return vars[key] }
}

type configCase struct {
	name     string
	vars     map[string]string
	wantErr  bool
	endpoint string
	headers  map[string]string
	timeout  time.Duration
	resource map[string]string
}

func validConfigCases() []configCase {
	return []configCase{
		{name: "off when unset", vars: map[string]string{}},
		{
			name:     "base endpoint gets the logs path",
			vars:     map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318/"},
			endpoint: "http://collector:4318/v1/logs",
		},
		{
			name:     "base endpoint keeps its query",
			vars:     map[string]string{"OTEL_EXPORTER_OTLP_ENDPOINT": "https://otlp.example/otlp?tenant=a"},
			endpoint: "https://otlp.example/otlp/v1/logs?tenant=a",
		},
		{
			name: "logs endpoint is used as-is and wins",
			vars: map[string]string{
				"OTEL_EXPORTER_OTLP_ENDPOINT":      "http://ignored:4318",
				"OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": "https://otlp.example/custom",
			},
			endpoint: "https://otlp.example/custom",
		},
		{
			name: "headers are percent-decoded and the logs variant wins",
			vars: map[string]string{
				"OTEL_EXPORTER_OTLP_ENDPOINT":     "https://otlp.example",
				"OTEL_EXPORTER_OTLP_HEADERS":      "x-ignored=1",
				"OTEL_EXPORTER_OTLP_LOGS_HEADERS": "authorization=Bearer%20abc, x-tenant=a=b",
			},
			endpoint: "https://otlp.example/v1/logs",
			headers:  map[string]string{"authorization": "Bearer abc", "x-tenant": "a=b"},
		},
		{
			name: "timeout in milliseconds",
			vars: map[string]string{
				"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318",
				"OTEL_EXPORTER_OTLP_TIMEOUT":  "2500",
			},
			endpoint: "http://collector:4318/v1/logs",
			timeout:  2500 * time.Millisecond,
		},
		{
			name: "service name beats resource attributes, which beat defaults",
			vars: map[string]string{
				"OTEL_EXPORTER_OTLP_ENDPOINT": "http://collector:4318",
				"OTEL_RESOURCE_ATTRIBUTES":    "service.name=from-attrs,deployment.environment=prod",
				"OTEL_SERVICE_NAME":           "edge",
			},
			endpoint: "http://collector:4318/v1/logs",
			resource: map[string]string{
				"service.name": "edge", "service.version": "1.2.3", "host.name": "node-1",
				"deployment.environment": "prod",
			},
		},
	}
}

func invalidConfigCases() []configCase {
	withEndpoint := func(name, key, value string) configCase {
		return configCase{name: name, wantErr: true, vars: map[string]string{
			"OTEL_EXPORTER_OTLP_ENDPOINT": "http://c:4318", key: value,
		}}
	}

	return []configCase{
		withEndpoint("protobuf is refused", "OTEL_EXPORTER_OTLP_PROTOCOL", "http/protobuf"),
		withEndpoint("non-http scheme", "OTEL_EXPORTER_OTLP_ENDPOINT", "grpc://c:4317"),
		withEndpoint("credentials in the URL", "OTEL_EXPORTER_OTLP_ENDPOINT", "https://user@c:4318"),
		withEndpoint("bad timeout", "OTEL_EXPORTER_OTLP_TIMEOUT", "10s"),
		withEndpoint("malformed headers", "OTEL_EXPORTER_OTLP_HEADERS", "novalue"),
		withEndpoint("bad percent-encoding", "OTEL_RESOURCE_ATTRIBUTES", "a=%zz"),
	}
}

// wantConfig is the Config a case expects, with the defaults filled in.
func wantConfig(tc configCase) Config {
	if tc.endpoint == "" {
		return Config{}
	}

	want := Config{
		Endpoint: tc.endpoint, Headers: tc.headers, Timeout: tc.timeout, Resource: tc.resource, Version: "1.2.3",
	}
	if want.Headers == nil {
		want.Headers = map[string]string{}
	}

	if want.Timeout == 0 {
		want.Timeout = defaultTimeout
	}

	if want.Resource == nil {
		want.Resource = map[string]string{"service.name": "g0efilter", "service.version": "1.2.3", "host.name": "node-1"}
	}

	return want
}

func TestConfigFromEnv(t *testing.T) {
	t.Parallel()

	for _, tc := range append(validConfigCases(), invalidConfigCases()...) {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cfg, err := ConfigFromEnv(env(tc.vars), "1.2.3", "node-1")
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}

			if err == nil && !reflect.DeepEqual(cfg, wantConfig(tc)) {
				t.Fatalf("config = %+v\nwant     %+v", cfg, wantConfig(tc))
			}
		})
	}
}

func TestRedactedEndpointDropsQuery(t *testing.T) {
	t.Parallel()

	cfg := Config{Endpoint: "https://otlp.example/v1/logs?api-key=secret"}
	if got := cfg.RedactedEndpoint(); got != "https://otlp.example/v1/logs" {
		t.Fatalf("redacted = %q", got)
	}
}

type drops struct {
	mu     sync.Mutex
	counts map[string]int
}

func (d *drops) record(reason string, count int) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.counts == nil {
		d.counts = map[string]int{}
	}

	d.counts[reason] += count
}

func (d *drops) get(reason string) int {
	d.mu.Lock()
	defer d.mu.Unlock()

	return d.counts[reason]
}

func newTestExporter(t *testing.T, handler http.HandlerFunc, headers map[string]string) (*Exporter, *drops) {
	t.Helper()

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	d := &drops{}
	exp := New(Config{
		Endpoint: srv.URL + "/v1/logs",
		Headers:  headers,
		Timeout:  3 * time.Second,
		Resource: map[string]string{"service.name": "g0efilter"},
		Version:  "1.2.3",
	}, nil, d.record)

	return exp, d
}

func TestExportWireFormat(t *testing.T) {
	t.Parallel()

	var (
		body    []byte
		headers http.Header
	)

	exp, _ := newTestExporter(t, func(_ http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
		headers = r.Header.Clone()
	}, map[string]string{"Authorization": "Bearer abc", "Content-Type": "text/plain"})

	at := time.Unix(1700000000, 5)
	exp.Export(Record{Time: at, Level: slog.LevelWarn, Event: "https.blocked", Attrs: map[string]any{
		"action": "BLOCKED", "destination_port": 443, "alert": true, "err": errDenied,
		"time": "dropped", "level": "dropped", "event": "dropped", "nil": nil,
	}})
	exp.Shutdown(5 * time.Second)

	if headers.Get("Content-Type") != "application/json" || headers.Get("Authorization") != "Bearer abc" {
		t.Fatalf("headers = %v", headers)
	}

	var req exportRequest

	err := json.Unmarshal(body, &req)
	if err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}

	logs := req.ResourceLogs[0].ScopeLogs[0]
	if len(logs.LogRecords) != 1 {
		t.Fatalf("records = %d, want 1", len(logs.LogRecords))
	}

	rec := logs.LogRecords[0]
	attrs := rec.Attributes
	rec.Attributes, rec.ObservedTimeUnixNano = nil, ""

	wantRec := logRecord{
		TimeUnixNano: "1700000000000000005", SeverityNumber: 13, SeverityText: "WARN", Body: stringValue("https.blocked"),
	}
	if logs.Scope != (scope{Name: "g0efilter", Version: "1.2.3"}) || !reflect.DeepEqual(rec, wantRec) {
		t.Fatalf("scope = %+v, record = %+v", logs.Scope, rec)
	}

	want := map[string]string{
		"g0efilter.action":           `{"stringValue":"BLOCKED"}`,
		"g0efilter.alert":            `{"boolValue":true}`,
		"g0efilter.destination_port": `{"intValue":"443"}`,
		"g0efilter.err":              `{"stringValue":"denied"}`,
	}
	if got := encodeAttributes(t, attrs); !reflect.DeepEqual(got, want) {
		t.Fatalf("attributes = %v, want %v", got, want)
	}
}

var errDenied = errors.New("denied")

func encodeAttributes(t *testing.T, attrs []keyValue) map[string]string {
	t.Helper()

	out := make(map[string]string, len(attrs))

	for _, kv := range attrs {
		encoded, err := json.Marshal(kv.Value)
		if err != nil {
			t.Fatalf("encode %s: %v", kv.Key, err)
		}

		out[kv.Key] = string(encoded)
	}

	return out
}

func TestExportRetriesRetryableStatus(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	exp, d := newTestExporter(t, func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}, nil)

	exp.Export(Record{Time: time.Now(), Event: "dns.allowed"})
	exp.Shutdown(5 * time.Second)

	if calls.Load() != 2 || d.get(ReasonExportFailed) != 0 {
		t.Fatalf("calls = %d, failed = %d; want a retry that succeeds", calls.Load(), d.get(ReasonExportFailed))
	}
}

func TestExportDoesNotRetryOrFollowRedirects(t *testing.T) {
	t.Parallel()

	for _, status := range []int{http.StatusBadRequest, http.StatusTemporaryRedirect} {
		var calls atomic.Int32

		exp, d := newTestExporter(t, func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)

			if status == http.StatusTemporaryRedirect {
				http.Redirect(w, r, "/elsewhere", status)

				return
			}

			w.WriteHeader(status)
		}, nil)

		exp.Export(Record{Time: time.Now(), Event: "dns.allowed"})
		exp.Shutdown(5 * time.Second)

		if calls.Load() != 1 || d.get(ReasonExportFailed) != 1 {
			t.Errorf("status %d: calls = %d, failed = %d; want one attempt and a dropped record",
				status, calls.Load(), d.get(ReasonExportFailed))
		}
	}
}

func TestExportDropsWhenQueueIsFull(t *testing.T) {
	t.Parallel()

	d := &drops{}
	exp := &Exporter{queue: make(chan Record, 1), onDrop: d.record}

	exp.Export(Record{Event: "first"})
	exp.Export(Record{Event: "second"})

	if d.get(ReasonQueueFull) != 1 || exp.queueDrops.Load() != 1 {
		t.Fatalf("queue_full drops = %d, want 1", d.get(ReasonQueueFull))
	}
}

func TestShutdownIsBoundedByTimeout(t *testing.T) {
	t.Parallel()

	release := make(chan struct{})

	exp, d := newTestExporter(t, func(_ http.ResponseWriter, r *http.Request) {
		// Reading the body lets the server notice the client giving up.
		_, _ = io.Copy(io.Discard, r.Body)

		select {
		case <-release:
		case <-r.Context().Done():
		}
	}, nil)
	t.Cleanup(func() { close(release) })

	exp.Export(Record{Time: time.Now(), Event: "dns.allowed"})

	start := time.Now()

	exp.Shutdown(200 * time.Millisecond)

	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("Shutdown took %v", elapsed)
	}

	if d.get(ReasonExportFailed) != 1 {
		t.Fatalf("the abandoned record was not counted as dropped")
	}
}

func TestToAnyValueKeepsBatchesEncodable(t *testing.T) {
	t.Parallel()

	_, err := json.Marshal(toAnyValue(math.NaN()))
	if err != nil {
		t.Fatalf("NaN made the record unencodable: %v", err)
	}

	if got := *toAnyValue(struct{ A int }{1}).StringValue; !strings.Contains(got, "1") {
		t.Fatalf("struct value = %q", got)
	}
}

func TestParseRetryAfter(t *testing.T) {
	t.Parallel()

	if got := parseRetryAfter("3"); got != 3*time.Second {
		t.Errorf("seconds: %v", got)
	}

	if got := parseRetryAfter(time.Now().Add(time.Hour).UTC().Format(http.TimeFormat)); got < 59*time.Minute {
		t.Errorf("date: %v", got)
	}

	for _, v := range []string{"", "-1", "soon"} {
		if got := parseRetryAfter(v); got != 0 {
			t.Errorf("%q: %v, want the default backoff", v, got)
		}
	}
}

func TestExportCountsPartiallyRejectedRecords(t *testing.T) {
	t.Parallel()

	exp, d := newTestExporter(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"partialSuccess":{"rejectedLogRecords":"1","errorMessage":"too old"}}`))
	}, nil)

	exp.Export(Record{Time: time.Now(), Event: "a"})
	exp.Export(Record{Time: time.Now(), Event: "b"})
	exp.Shutdown(5 * time.Second)

	if d.get(ReasonRejected) != 1 || d.get(ReasonExportFailed) != 0 {
		t.Fatalf("rejected = %d, failed = %d; want 1 and 0", d.get(ReasonRejected), d.get(ReasonExportFailed))
	}
}

func TestParseAck(t *testing.T) {
	t.Parallel()

	for body, want := range map[string]ack{
		"":   {},
		"{}": {},
		`{"partialSuccess":{"rejectedLogRecords":"2","errorMessage":"too old"}}`: {rejected: 2, message: "too old"},
		`{"partialSuccess":{"errorMessage":"use a newer schema"}}`:               {message: "use a newer schema"},
		"<html>ok</html>":           {invalid: true},
		`{"partialSuccess":{"rejec`: {invalid: true},
	} {
		if got := parseAck([]byte(body)); got != want {
			t.Errorf("parseAck(%q) = %+v, want %+v", body, got, want)
		}
	}
}

func TestRetryAfterHoldsLaterBatches(t *testing.T) {
	t.Parallel()

	var calls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
		}
	}))
	t.Cleanup(srv.Close)

	d := &drops{}
	exp := newExporter(Config{Endpoint: srv.URL, Timeout: 100 * time.Millisecond}, nil, d.record)

	t.Cleanup(exp.cancel)

	// The pause outlasts the first batch's timeout, so that batch is dropped...
	exp.send([]Record{{Event: "first"}})

	start := time.Now()

	// ...and the next one waits it out instead of hitting the throttled endpoint.
	exp.send([]Record{{Event: "second"}})

	if elapsed := time.Since(start); elapsed < 500*time.Millisecond {
		t.Fatalf("second batch sent after %v, inside the Retry-After pause", elapsed)
	}

	if calls.Load() != 2 || d.get(ReasonExportFailed) != 1 {
		t.Fatalf("calls = %d, failed = %d; want 2 and 1", calls.Load(), d.get(ReasonExportFailed))
	}
}

func TestWarnSuppressesRepeats(t *testing.T) {
	t.Parallel()

	exp := newExporter(Config{}, nil, nil)
	t.Cleanup(exp.cancel)

	exp.warn("otlp.test")
	exp.warn("otlp.test")
	exp.warn("otlp.other")

	if exp.suppressed["otlp.test"] != 1 || exp.suppressed["otlp.other"] != 0 {
		t.Fatalf("suppressed = %v, want one repeat of otlp.test only", exp.suppressed)
	}
}

func TestShutdownReturnsWhileRecordsKeepArriving(t *testing.T) {
	t.Parallel()

	exp, _ := newTestExporter(t, func(http.ResponseWriter, *http.Request) {}, nil)

	stop := make(chan struct{})

	t.Cleanup(func() { close(stop) })

	go func() {
		for {
			select {
			case <-stop:
				return
			default:
				exp.Export(Record{Time: time.Now(), Event: "dns.allowed"})
			}
		}
	}()

	done := make(chan struct{})

	go func() {
		exp.Shutdown(time.Second)
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Shutdown kept draining records that arrived after it began")
	}
}

// Network errors must not echo the endpoint, whose query may carry a token.
func TestAttemptErrorOmitsTheEndpoint(t *testing.T) {
	t.Parallel()

	exp := New(Config{Endpoint: "http://127.0.0.1:1/v1/logs?api-key=secret", Timeout: time.Second}, nil, nil)

	t.Cleanup(func() { exp.Shutdown(time.Second) })

	_, _, err := exp.attempt(t.Context(), []byte("{}"))
	if err == nil || strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), "127.0.0.1:1/v1") {
		t.Fatalf("err = %v", err)
	}
}

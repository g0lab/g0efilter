//nolint:testpackage // exercises unexported alert helpers
package telemetry

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/agent/actions"
	"github.com/g0lab/g0efilter/agent/metrics"
	"github.com/g0lab/g0efilter/agent/otlp"
	"github.com/g0lab/g0efilter/agent/recovery"
)

func TestShouldAlert(t *testing.T) {
	t.Parallel()

	if !shouldAlert(map[string]any{actions.KeyAlert: true}) {
		t.Error("alert=true should alert")
	}

	if shouldAlert(map[string]any{actions.KeyAlert: false}) {
		t.Error("alert=false should not alert")
	}

	if shouldAlert(map[string]any{actions.KeyAlert: "true"}) {
		t.Error("only a boolean alert flag should alert")
	}

	if shouldAlert(map[string]any{}) {
		t.Error("missing alert key should not alert")
	}
}

func TestBuildDestinationString(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		attrs map[string]any
		want  string
	}{
		{"https wins", map[string]any{"https": "a.example", "host": "b.example"}, "a.example"},
		{"qname", map[string]any{"qname": "q.example"}, "q.example"},
		{"ip and port", map[string]any{"destination_ip": "1.2.3.4", keyDestinationPort: "443"}, "1.2.3.4:443"},
		{"ip only", map[string]any{"destination_ip": "1.2.3.4"}, "1.2.3.4"},
		{"unknown", map[string]any{}, "unknown destination"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := buildDestinationString(tc.attrs); got != tc.want {
				t.Errorf("buildDestinationString = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestNewFromEnvNilWhenUnconfigured(t *testing.T) {
	t.Setenv("NOTIFICATION_URLS", "")
	t.Setenv("KUBE_EVENTS", "")
	t.Setenv("METRICS_ADDR", "")

	if h, _ := NewFromEnv(io.Discard, slog.LevelInfo, otlp.Config{}); h != nil {
		t.Fatalf("expected nil hook when unconfigured, got %T", h)
	}
}

// Decisions other than allowlisted-IP connections are exported, and Stop flushes them.
func TestShipperExportsDecisions(t *testing.T) {
	t.Setenv("NOTIFICATION_URLS", "")
	t.Setenv("KUBE_EVENTS", "")
	t.Setenv("METRICS_ADDR", "")

	bodies := make(chan string, 4)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		data, _ := io.ReadAll(r.Body)
		bodies <- string(data)

		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	hook, _ := NewFromEnv(io.Discard, slog.LevelInfo, otlp.Config{
		Endpoint: srv.URL + "/v1/logs",
		Timeout:  time.Second,
	})
	if hook == nil {
		t.Fatal("expected a hook with export configured")
	}

	hook.Handle(t.Context(), time.Now(), slog.LevelWarn, "https.blocked", map[string]any{
		"action": actions.ActionBlocked,
		"https":  "evil.example",
	})
	hook.Handle(t.Context(), time.Now(), slog.LevelInfo, "startup.ready", map[string]any{"mode": "https"})
	hook.Handle(t.Context(), time.Now(), slog.LevelInfo, "nflog.allowed", map[string]any{
		"action": actions.ActionAllowed, "component": "nflog", "destination_ip": "10.0.0.1",
	})
	hook.Stop(5 * time.Second)

	close(bodies)

	var events []string

	for body := range bodies {
		if !strings.Contains(body, `"g0efilter.https"`) {
			t.Errorf("decision attributes missing from export: %s", body)
		}

		events = append(events, exportedEvents(t, body)...)
	}

	if !reflect.DeepEqual(events, []string{"https.blocked"}) {
		t.Fatalf("exported events = %v, want only the blocked decision", events)
	}
}

func exportedEvents(t *testing.T, body string) []string {
	t.Helper()

	var request struct {
		ResourceLogs []struct {
			ScopeLogs []struct {
				LogRecords []struct {
					Body struct {
						StringValue string `json:"stringValue"`
					} `json:"body"`
				} `json:"logRecords"`
			} `json:"scopeLogs"`
		} `json:"resourceLogs"`
	}

	err := json.Unmarshal([]byte(body), &request)
	if err != nil {
		t.Fatalf("decode export: %v", err)
	}

	var events []string

	for _, resource := range request.ResourceLogs {
		for _, scope := range resource.ScopeLogs {
			for _, record := range scope.LogRecords {
				events = append(events, record.Body.StringValue)
			}
		}
	}

	return events
}

func TestHandleCountsContainedPanics(t *testing.T) {
	t.Parallel()

	registry := metrics.New()
	shipper := &Shipper{metrics: registry}

	shipper.Handle(t.Context(), time.Now(), slog.LevelError, recovery.PanicMessage, map[string]any{
		keyComponent: "dns",
		"panic":      "boom",
	})

	var out strings.Builder

	err := registry.Render(&out)
	if err != nil {
		t.Fatalf("render: %v", err)
	}

	if !strings.Contains(out.String(), `g0efilter_panics_total{component="dns"} 1`) {
		t.Errorf("a contained panic was not counted:\n%s", out.String())
	}
}

func TestHandleDoesNotTreatAPanicAsADenial(t *testing.T) {
	t.Parallel()

	registry := metrics.New()
	shipper := &Shipper{metrics: registry}

	shipper.Handle(t.Context(), time.Now(), slog.LevelError, recovery.PanicMessage, map[string]any{
		keyComponent:     "dns",
		actions.KeyAlert: true,
	})

	var out strings.Builder

	err := registry.Render(&out)
	if err != nil {
		t.Fatalf("render: %v", err)
	}

	if strings.Contains(out.String(), "g0efilter_denials_total{component=\"dns\"") {
		t.Errorf("a panic must not be recorded as a policy denial:\n%s", out.String())
	}
}

func TestAGrantChangeIsNotCountedAsAConnection(t *testing.T) {
	t.Parallel()

	registry := metrics.New()
	shipper := &Shipper{metrics: registry}

	shipper.Handle(t.Context(), time.Now(), slog.LevelInfo, "policy.grant_added", map[string]any{
		keyComponent: "policy",
		"action":     actions.ActionPolicy,
	})

	var out strings.Builder

	err := registry.Render(&out)
	if err != nil {
		t.Fatalf("render: %v", err)
	}

	if strings.Contains(out.String(), `component="policy"`) {
		t.Errorf("a grant change was counted as traffic:\n%s", out.String())
	}
}

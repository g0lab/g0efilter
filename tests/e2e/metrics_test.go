package e2e_test

import (
	"strings"
	"testing"
	"time"

	"github.com/g0lab/g0efilter/tests/e2e/internal/harness"
)

const (
	verdictWait = 15 * time.Second
	verdictPoll = 500 * time.Millisecond
)

// TestPhase30Metrics scrapes the Prometheus endpoint in every mode. Dashboards and
// alerts parse these names and labels, so they must not change unannounced.
func TestPhase30Metrics(t *testing.T) {
	t.Parallel()

	mode := harness.ModeFromEnv(t)
	s := harness.Shared(t, harness.BaselineConfig(t, mode))
	s.ResetPolicy(t)

	s.AssertBlocked(t, "https://denied.g0lab.com")

	denial := map[string]string{"component": "dns"}
	if mode == harness.FilterModeHTTPS {
		denial = map[string]string{"component": "https", "reason": "not-allowlisted"}
	}

	text := s.Metrics(t)

	for _, family := range []string{
		"g0efilter_connections_total",
		"g0efilter_denials_total",
		"g0efilter_policy_reloads_total",
		"g0efilter_panics_total",
		"g0efilter_otlp_dropped_records_total",
	} {
		if !strings.Contains(text, "# TYPE "+family+" counter\n") {
			t.Errorf("no %s counter:\n%s", family, text)
		}
	}

	for _, sample := range []struct {
		name   string
		labels map[string]string
	}{
		{"g0efilter_connections_total", map[string]string{"component": denial["component"], "action": "BLOCKED"}},
		{"g0efilter_denials_total", denial},
	} {
		if value, ok := harness.MetricValue(text, sample.name, sample.labels); !ok || value < 1 {
			t.Errorf("%s%v = %v (found %v), want at least 1:\n%s", sample.name, sample.labels, value, ok, text)
		}
	}
}

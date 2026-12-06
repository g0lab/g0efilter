package harness

import (
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// MetricsAddr is METRICS_ADDR in compose.test.yaml.
const MetricsAddr = "127.0.0.1:9095"

var metricLabel = regexp.MustCompile(`(\w+)="((?:[^"\\]|\\.)*)"`)

// Metrics scrapes the agent's Prometheus endpoint from the workload, which shares
// its loopback.
func (s *Stack) Metrics(t *testing.T) string {
	t.Helper()

	res := s.ExecTester(t, "curl", "-fsS", "--max-time", "10", "http://"+MetricsAddr+"/metrics")
	if res.ExitCode != 0 {
		t.Fatalf("scrape %s: exit %d: %s", MetricsAddr, res.ExitCode, res.Output)
	}

	return res.Output
}

// MetricValue sums the samples of name whose labels include every pair in labels,
// and reports whether any matched.
func MetricValue(text, name string, labels map[string]string) (float64, bool) {
	var (
		total float64
		found bool
	)

	for line := range strings.SplitSeq(text, "\n") {
		series, value, ok := strings.Cut(strings.TrimSpace(line), "} ")
		if !ok {
			series, value, ok = strings.Cut(strings.TrimSpace(line), " ")
		}

		metric, rendered, _ := strings.Cut(series, "{")
		if !ok || metric != name {
			continue
		}

		have := map[string]string{}
		for _, match := range metricLabel.FindAllStringSubmatch(rendered, -1) {
			have[match[1]] = match[2]
		}

		matched := true

		for key, want := range labels {
			if have[key] != want {
				matched = false
			}
		}

		number, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if matched && err == nil {
			total += number
			found = true
		}
	}

	return total, found
}

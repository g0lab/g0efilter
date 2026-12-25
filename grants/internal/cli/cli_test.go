package cli_test

import (
	"io"
	"strings"
	"testing"

	"github.com/g0lab/g0efilter/grants/internal/cli"
)

func TestAnEnvironmentVariableThatDoesNotParseStopsTheCommand(t *testing.T) {
	for name, tc := range map[string]struct {
		variable, value string
		args            []string
	}{
		"the relay's cap":                   {"RELAY_MAX_MINUTES", "15m", []string{"relay"}},
		"the MCP server's wait has no unit": {"RELAY_WAIT", "120", []string{"mcp"}},
		"a request's wait has no unit":      {"RELAY_WAIT", "120", []string{"request", "-reason", "x", "a.example.com"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv(tc.variable, tc.value)

			var stderr strings.Builder

			code := cli.Run(t.Context(), tc.args, strings.NewReader(""), io.Discard, &stderr, cli.Build{})
			if code != cli.ExitError || !strings.Contains(stderr.String(), tc.variable) {
				t.Errorf("exit %d, %q; want an error naming %s", code, stderr.String(), tc.variable)
			}
		})
	}
}

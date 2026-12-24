//nolint:testpackage // writes its policy with the package's own helper
package policy

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

//nolint:paralleltest // replaces the process-wide logger
func TestAKeyThePolicyDoesNotKnowIsWarnedAboutAndIgnored(t *testing.T) {
	const known = "default_action: allow\nallowlist:\n  domains: ['a.example.com']\n"

	for name, tc := range map[string]struct {
		document, warned string
	}{
		"a misspelled denylist": {known + "denylst:\n  domains: ['b.example.com']\n", "denylst"},
		"a misspelled list":     {"allowlist:\n  domians: ['b.example.com']\n", "domians"},
		"only known keys":       {known, ""},
		"an empty document":     {"", ""},
	} {
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer

			previous := slog.Default()

			slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
			t.Cleanup(func() { slog.SetDefault(previous) })

			_, err := ReadFile(writePolicy(t, tc.document))
			if err != nil {
				t.Fatal(err)
			}

			warned := strings.Contains(logs.String(), "policy.unknown_keys")
			if warned != (tc.warned != "") || !strings.Contains(logs.String(), tc.warned) {
				t.Errorf("logged %q, want a warning naming %q", logs.String(), tc.warned)
			}
		})
	}
}

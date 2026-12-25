//nolint:testpackage // writes its policy with the package's own helper
package policy

import (
	"errors"
	"testing"
)

func TestAPolicyWithRulesInASecondDocumentIsRefused(t *testing.T) {
	t.Parallel()

	const first = "---\ndefault_action: allow\n"

	for name, tc := range map[string]struct {
		document string
		refused  bool
	}{
		"one document":               {first, false},
		"a trailing separator":       {first + "---\n", false},
		"an end marker":              {first + "...\n", false},
		"a trailing comment":         {first + "---\n# nothing\n", false},
		"a denylist in a second":     {first + "---\ndenylist:\n  domains: ['b.example.com']\n", true},
		"a denylist after an empty":  {first + "---\n---\ndenylist:\n  domains: ['b.example.com']\n", true},
		"an empty document, then it": {"---\n---\ndenylist:\n  domains: ['b.example.com']\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := ReadFile(writePolicy(t, tc.document))
			if errors.Is(err, errPolicyDocs) != tc.refused || (err != nil) != tc.refused {
				t.Errorf("ReadFile = %v, want refused %v", err, tc.refused)
			}
		})
	}
}

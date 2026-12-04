// Package doccheck reads the decision record contract from docs/policy.md, so
// the tests of every component that writes decision records check them against
// the one documented list.
package doccheck

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

var errNoFields = errors.New("docs/policy.md documents no decision record fields")

// DecisionFields returns the fields docs/policy.md promises on every decision
// record from component. It reads the file relative to a package directory two
// levels below the repository root, where `go test` runs.
func DecisionFields(component string) ([]string, error) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "policy.md"))
	if err != nil {
		return nil, fmt.Errorf("read the decision record contract: %w", err)
	}

	_, section, _ := strings.Cut(string(raw), "\n## Decision records\n")

	var fields []string

	for line := range strings.SplitSeq(section, "\n") {
		if strings.HasPrefix(line, "## ") {
			break
		}

		cols := strings.Split(line, "|")
		if len(cols) < 4 || !strings.HasPrefix(strings.TrimSpace(cols[1]), "`") {
			continue
		}

		records := strings.Split(strings.TrimSpace(cols[2]), ", ")
		if !slices.Contains(records, "all") && !slices.Contains(records, component) {
			continue
		}

		for field := range strings.SplitSeq(cols[1], ",") {
			fields = append(fields, strings.Trim(strings.TrimSpace(field), "`"))
		}
	}

	if len(fields) == 0 {
		return nil, fmt.Errorf("%w for %s", errNoFields, component)
	}

	return fields, nil
}

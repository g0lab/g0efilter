package repo_test

import (
	"os"
	"path/filepath"
	"testing"

	"go.yaml.in/yaml/v4"
)

// A workflow without top-level permissions hands any job added later the repository's
// default token, so each declares them, granting no write, and jobs ask for what they need.
func TestEveryWorkflowDeclaresTopLevelPermissionsThatGrantNoWrite(t *testing.T) {
	t.Parallel()

	for _, name := range workflowFiles(t) {
		content, err := os.ReadFile(name) //nolint:gosec // paths come from the fixed workflow glob
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}

		var parsed struct {
			Permissions any `yaml:"permissions"`
		}

		err = yaml.Unmarshal(content, &parsed)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		for _, problem := range topLevelWrites(parsed.Permissions) {
			t.Errorf("%s %s", filepath.Base(name), problem)
		}
	}
}

// topLevelWrites lists what a workflow's top-level permissions grant beyond reading.
func topLevelWrites(permissions any) []string {
	switch permissions := permissions.(type) {
	case nil:
		return []string{"declares no top-level permissions"}
	case string:
		if permissions != "read-all" {
			return []string{"grants " + permissions + " at the top level"}
		}
	case map[string]any:
		var writes []string

		for scope, level := range permissions {
			if level == "write" {
				writes = append(writes, "grants "+scope+": write at the top level")
			}
		}

		return writes
	default:
		return []string{"declares top-level permissions of an unknown shape"}
	}

	return nil
}

func TestTopLevelPermissionsThatGrantAWriteAreRefused(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		permissions string
		refused     bool
	}{
		"none":             {"permissions: {}", false},
		"read":             {"permissions:\n  contents: read", false},
		"read-all":         {"permissions: read-all", false},
		"undeclared":       {"name: x", true},
		"a write":          {"permissions:\n  contents: read\n  pull-requests: write", true},
		"write-all":        {"permissions: write-all", true},
		"an unknown shape": {"permissions: [contents]", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var parsed struct {
				Permissions any `yaml:"permissions"`
			}

			err := yaml.Unmarshal([]byte(tc.permissions), &parsed)
			if err != nil {
				t.Fatal(err)
			}

			if got := topLevelWrites(parsed.Permissions); (len(got) > 0) != tc.refused {
				t.Errorf("topLevelWrites = %v, want refused: %v", got, tc.refused)
			}
		})
	}
}

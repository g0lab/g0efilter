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
			Permissions *yaml.Node `yaml:"permissions"`
		}

		err = yaml.Unmarshal(content, &parsed)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		switch permissions := parsed.Permissions; {
		case permissions == nil:
			t.Errorf("%s declares no top-level permissions", filepath.Base(name))
		case permissions.Kind == yaml.ScalarNode:
			if permissions.Value != "read-all" {
				t.Errorf("%s grants %q at the top level", filepath.Base(name), permissions.Value)
			}
		default:
			for i := 1; i < len(permissions.Content); i += 2 {
				if scope := permissions.Content[i-1].Value; permissions.Content[i].Value == "write" {
					t.Errorf("%s grants %s: write at the top level", filepath.Base(name), scope)
				}
			}
		}
	}
}

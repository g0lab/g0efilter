package repo_test

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var workspaceGoPattern = regexp.MustCompile(`(?m)^go (\d+\.\d+\.\d+)$`)

func goModules() []string {
	return []string{"agent", "controller", "grants", "tests", "tests/e2e"}
}

func TestGoWorkspaceContainsEveryModule(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")
	workspace := readFile(t, filepath.Join(root, "go.work"))

	_, err := os.Stat(filepath.Join(root, "go.mod"))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("root go.mod must not exist after the component module split: %v", err)
	}

	// go.work is the single source of truth, so a bump only has to happen once.
	match := workspaceGoPattern.FindStringSubmatch(workspace)
	if match == nil {
		t.Fatal("go.work has no go directive")
	}

	for _, module := range goModules() {
		if !strings.Contains(workspace, "\t./"+module+"\n") {
			t.Errorf("go.work does not include ./%s", module)
		}

		moduleFile := readFile(t, filepath.Join(root, module, "go.mod"))
		if !strings.Contains(moduleFile, "\ngo "+match[1]+"\n") {
			t.Errorf("%s/go.mod uses a different Go version than go.work (%s)", module, match[1])
		}
	}
}

func readFile(t *testing.T, name string) string {
	t.Helper()

	content, err := os.ReadFile(name) //nolint:gosec // fixed repository paths supplied by tests
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}

	return string(content)
}

package repo_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

var fuzzTargetPattern = regexp.MustCompile(`(?m)^func Fuzz[A-Za-z0-9_]*\(`)

// fuzzPackages lists, relative to the repository root, every directory holding a
// Go fuzz target in the modules scripts/test-fuzz.sh fuzzes.
func fuzzPackages(t *testing.T, root string) []string {
	t.Helper()

	var dirs []string

	for _, module := range []string{"agent", "controller", "grants"} {
		err := filepath.WalkDir(filepath.Join(root, module), func(path string, entry fs.DirEntry, err error) error {
			if err != nil || skippedDir(entry) {
				return err
			}

			dir, err := filepath.Rel(root, filepath.Dir(path))
			if err != nil {
				return fmt.Errorf("relative path of %s: %w", path, err)
			}

			if isFuzzFile(t, path, entry) && !slices.Contains(dirs, filepath.ToSlash(dir)) {
				dirs = append(dirs, filepath.ToSlash(dir))
			}

			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", module, err)
		}
	}

	return dirs
}

func skippedDir(entry fs.DirEntry) bool {
	return entry.IsDir() && (entry.Name() == "testdata" || entry.Name() == "node_modules")
}

func isFuzzFile(t *testing.T, path string, entry fs.DirEntry) bool {
	t.Helper()

	return entry.Type().IsRegular() && strings.HasSuffix(path, "_test.go") &&
		fuzzTargetPattern.MatchString(readFile(t, path))
}

// A pull request that changes a fuzz target's package must give it a smoke run, so
// the workflow's paths filter has to name every such package.
func TestFuzzWorkflowRunsForEveryPackageWithAFuzzTarget(t *testing.T) {
	t.Parallel()

	root := filepath.Join("..", "..")

	var workflow struct {
		On struct {
			PullRequest struct {
				Paths []string `yaml:"paths"`
			} `yaml:"pull_request"` //nolint:tagliatelle // GitHub's own key
		} `yaml:"on"`
	}

	err := yaml.Unmarshal([]byte(readFile(t, filepath.Join(root, ".github", "workflows", "fuzz.yaml"))), &workflow)
	if err != nil {
		t.Fatalf("parse fuzz.yaml: %v", err)
	}

	packages := fuzzPackages(t, root)
	if len(packages) == 0 {
		t.Fatal("found no fuzz targets; the walk is broken")
	}

	for _, dir := range packages {
		covered := slices.ContainsFunc(workflow.On.PullRequest.Paths, func(pattern string) bool {
			prefix, recursive := strings.CutSuffix(pattern, "**")

			return recursive && strings.HasPrefix(dir+"/", prefix)
		})
		if !covered {
			t.Errorf("fuzz.yaml's pull_request paths do not cover %s, which holds a fuzz target", dir)
		}
	}
}

// fuzzEnv stubs go so scripts/test-fuzz.sh finds FuzzOne and FuzzTwo in the agent
// module alone, and records each go test it would run in the returned file.
func fuzzEnv(t *testing.T, env ...string) ([]string, string) {
	t.Helper()

	pkg := t.TempDir()

	err := os.WriteFile(filepath.Join(pkg, "x_test.go"),
		[]byte("package x\n\nfunc FuzzOne(f *testing.F) {}\n\nfunc FuzzTwo(f *testing.F) {}\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return fuzzStub(t, `[[ "$PWD" != */agent ]] || printf '%s\texample.com/agent/x\n' "`+pkg+`"`, env...)
}

// fuzzStub stubs go, running list as `go list` and recording each go test.
func fuzzStub(t *testing.T, list string, env ...string) ([]string, string) {
	t.Helper()

	calls := filepath.Join(t.TempDir(), "calls")
	bin := t.TempDir()

	stub := `#!/usr/bin/env bash
case "$1" in
  list) ` + list + ` ;;
  test) printf '%s\n' "$*" >> "` + calls + `" ;;
esac
`

	//nolint:gosec // an executable test stub
	err := os.WriteFile(filepath.Join(bin, "go"), []byte(stub), 0o700)
	if err != nil {
		t.Fatal(err)
	}

	return append([]string{"PATH=" + bin + ":/usr/bin:/bin"}, env...), calls
}

func TestFuzzBudgetIsSplitEvenlySoTheRunNeverOutgrowsIt(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		env  []string
		each string
	}{
		"a budget in minutes":              {[]string{"FUZZ_BUDGET=1m"}, "-fuzztime=30s"},
		"a budget in seconds":              {[]string{"FUZZ_BUDGET=90s"}, "-fuzztime=45s"},
		"a budget under a second a target": {[]string{"FUZZ_BUDGET=1s"}, "-fuzztime=1s"},
		"a time per target, as before":     {[]string{"FUZZTIME=5s"}, "-fuzztime=5s"},
		"neither, the short smoke run":     {nil, "-fuzztime=20s"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			env, calls := fuzzEnv(t, tc.env...)

			out, code := runScript(t, env, "scripts/test-fuzz.sh")
			if code != 0 {
				t.Fatalf("exit %d: %s", code, out)
			}

			lines := strings.Split(strings.TrimSpace(readFile(t, calls)), "\n")
			if len(lines) != 2 {
				t.Fatalf("ran %d fuzz targets, want 2: %q", len(lines), lines)
			}

			for _, line := range lines {
				if !strings.HasSuffix(line, " "+tc.each) {
					t.Errorf("go %s; want %s", line, tc.each)
				}
			}
		})
	}
}

// Each refusal comes before any go test, so these run offline.
func TestFuzzRefusesABudgetItCannotKeep(t *testing.T) {
	t.Parallel()

	for name, env := range map[string][]string{
		"a budget and a time per target": {"FUZZ_BUDGET=25m", "FUZZTIME=1m"},
		"a budget without a unit":        {"FUZZ_BUDGET=25"},
		"a budget in hours":              {"FUZZ_BUDGET=1h"},
		"a budget of nothing":            {"FUZZ_BUDGET=0m"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			stubbed, calls := fuzzEnv(t, env...)

			out, code := runScript(t, stubbed, "scripts/test-fuzz.sh")
			if code != 2 {
				t.Errorf("exit %d, output %q; want exit 2", code, out)
			}

			if exists(calls) {
				t.Error("go test ran before the refusal")
			}
		})
	}
}

// A module go list cannot read, or a run that finds nothing, must fail rather than
// pass having fuzzed nothing; a filter matching nothing is the caller's own choice.
func TestFuzzFailsWhenItCannotFindItsTargets(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		list, filter string
		code         int
	}{
		"a module go list cannot read": {`[[ "$PWD" != */controller ]] || exit 1`, "", 1},
		"no target in any module":      {`:`, "", 1},
		"a filter matching nothing":    {`:`, "nothing", 0},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			env, calls := fuzzStub(t, tc.list)

			args := []string{}
			if tc.filter != "" {
				args = append(args, tc.filter)
			}

			out, code := runScript(t, env, "scripts/test-fuzz.sh", args...)
			if code != tc.code {
				t.Errorf("exit %d, output %q; want exit %d", code, out, tc.code)
			}

			if exists(calls) {
				t.Error("go test ran although no target was found")
			}
		})
	}
}

package repo_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fuzzEnv stubs go so scripts/test-fuzz.sh finds FuzzOne and FuzzTwo in the agent
// module alone, and records each go test it would run in the returned file.
func fuzzEnv(t *testing.T, env ...string) ([]string, string) {
	t.Helper()

	pkg := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")
	bin := t.TempDir()

	err := os.WriteFile(filepath.Join(pkg, "x_test.go"),
		[]byte("package x\n\nfunc FuzzOne(f *testing.F) {}\n\nfunc FuzzTwo(f *testing.F) {}\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	stub := `#!/usr/bin/env bash
case "$1" in
  list) [[ "$PWD" != */agent ]] || printf '%s\texample.com/agent/x\n' "` + pkg + `" ;;
  test) printf '%s\n' "$*" >> "` + calls + `" ;;
esac
`

	//nolint:gosec // an executable test stub
	err = os.WriteFile(filepath.Join(bin, "go"), []byte(stub), 0o700)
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

package repo_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

const e2eShard = ".github/scripts/e2e-shard.sh"

// e2eTests lists the E2E suite's tests, which its own module compiles and this one reads.
func e2eTests(t *testing.T) []string {
	t.Helper()

	files, err := filepath.Glob(filepath.Join("..", "e2e", "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}

	var tests []string

	for _, file := range files {
		for _, match := range regexp.MustCompile(`(?m)^func (Test\w+)\(t `).FindAllStringSubmatch(readFile(t, file), -1) {
			tests = append(tests, match[1])
		}
	}

	if len(tests) == 0 {
		t.Fatal("found no E2E tests")
	}

	return tests
}

// fakeSuite stands in for the compiled suite and the fixture beside it: it lists tests, or
// echoes its arguments.
func fakeSuite(t *testing.T, tests []string) string {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "e2e.test")
	script := "#!/usr/bin/env bash\n" +
		"[ \"$1\" != -test.list ] || { printf '%s\\n' " + strings.Join(tests, " ") + "; exit 0; }\n" +
		"[ -x \"$E2E_DNSFIXTURE\" ] || exit 3\n" +
		"printf '%s\\n' \"$@\"\n"

	for _, file := range []string{path, filepath.Join(dir, "dnsfixture")} {
		err := os.WriteFile(file, []byte(script), 0o700) //nolint:gosec // the test runs it
		if err != nil {
			t.Fatal(err)
		}
	}

	return path
}

// shardTests runs a shard with env and returns the tests its -test.run or -test.skip selects.
func shardTests(t *testing.T, env []string, shard string, tests []string) []string {
	t.Helper()

	out, code := runScript(t, env, e2eShard, shard, fakeSuite(t, tests))
	if code != 0 {
		t.Fatalf("shard %s: exit %d: %s", shard, code, out)
	}

	args := strings.Split(strings.TrimSpace(out), "\n")
	if len(args) < 2 {
		t.Fatalf("shard %s ran the suite with %q", shard, args)
	}

	flag, pattern := args[len(args)-2], regexp.MustCompile(args[len(args)-1])

	var selected []string

	for _, name := range tests {
		if pattern.MatchString(name) == (flag == "-test.run") {
			selected = append(selected, name)
		}
	}

	return selected
}

// TestEveryE2ETestRunsInExactlyOneShard reads the shards from the workflow, so dropping
// one there, or a test added to the suite, cannot leave a test unrun.
func TestEveryE2ETestRunsInExactlyOneShard(t *testing.T) {
	t.Parallel()

	var parsed struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Mode  []string `yaml:"mode"`
					Shard []string `yaml:"shard"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
			Steps []struct {
				Run string            `yaml:"run"`
				Env map[string]string `yaml:"env"`
			} `yaml:"steps"`
		} `yaml:"jobs"`
	}

	err := yaml.Unmarshal([]byte(readFile(t, filepath.Join("..", "..", ".github", "workflows", "test.yaml"))), &parsed)
	if err != nil {
		t.Fatal(err)
	}

	matrix := parsed.Jobs["e2e"].Strategy.Matrix
	if modes := []string{"https", "dns", "dns-strict"}; !slices.Equal(matrix.Mode, modes) {
		t.Errorf("the E2E job runs modes %q, want %q", matrix.Mode, modes)
	}

	steps := parsed.Jobs["kubernetes"].Steps
	if len(steps) == 0 || !strings.HasPrefix(steps[len(steps)-1].Run, e2eShard+" kubernetes ") {
		t.Fatal("the kubernetes job does not end by running the kubernetes shard")
	}

	tests := e2eTests(t)
	runs := map[string]int{}

	count := func(env []string, shard string) {
		for _, name := range shardTests(t, env, shard, tests) {
			runs[name]++
		}
	}

	for _, shard := range matrix.Shard {
		count(nil, shard)
	}

	// With the job's own environment, which the shard refuses if its tests would skip.
	jobEnv := steps[len(steps)-1].Env
	env := make([]string, 0, len(jobEnv))

	for name, value := range jobEnv {
		env = append(env, name+"="+value)
	}

	count(env, "kubernetes")

	for _, name := range tests {
		if runs[name] != 1 {
			t.Errorf("%s runs in %d shards, want 1", name, runs[name])
		}
	}
}

func TestTheE2EShardRefusesWhatWouldRunNothing(t *testing.T) {
	t.Parallel()

	tests := e2eTests(t)
	renamed := slices.DeleteFunc(slices.Clone(tests), func(name string) bool { return name == "TestPhase31Throughput" })

	alone := fakeSuite(t, tests)

	err := os.Remove(filepath.Join(filepath.Dir(alone), "dnsfixture"))
	if err != nil {
		t.Fatal(err)
	}

	for name, tc := range map[string]struct {
		env  []string
		args []string
		want string
	}{
		"an unknown shard":    {nil, []string{"slow", fakeSuite(t, tests)}, "unknown shard 'slow'"},
		"no suite":            {nil, []string{"load", filepath.Join(t.TempDir(), "e2e.test")}, "there is no suite at"},
		"no fixture":          {nil, []string{"load", alone}, "there is no dnsfixture beside"},
		"a test renamed away": {nil, []string{"load", fakeSuite(t, renamed)}, "no test is named TestPhase31Throughput"},
		"no arguments":        {nil, nil, "usage: e2e-shard.sh"},
		"kubernetes left off": {
			[]string{"E2E_FILTER_MODE=https"}, []string{"kubernetes", fakeSuite(t, tests)}, "needs E2E_K8S=true",
		},
		"kubernetes in another mode": {
			[]string{"E2E_K8S=true", "E2E_FILTER_MODE=dns"},
			[]string{"kubernetes", fakeSuite(t, tests)},
			"needs E2E_FILTER_MODE=https",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, tc.env, e2eShard, tc.args...)
			if code != 1 || !strings.Contains(out, "::error::e2e-shard: ") || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d, output %q; want a refusal saying %q", code, out, tc.want)
			}
		})
	}
}

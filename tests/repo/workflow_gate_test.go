package repo_test

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"go.yaml.in/yaml/v4"
)

// gatedWorkflows fan every job into a single `result` job, so branch protection needs one
// required check instead of one per job.
func gatedWorkflows() []string {
	return []string{
		".github/workflows/action-test.yaml",
		".github/workflows/ci-go.yaml",
		".github/workflows/test.yaml",
	}
}

// advisoryJobs report without blocking a merge or a release, so they stay out of the result
// job's needs. Listing one here is the only way out of the required check.
func advisoryJobs() map[string]bool {
	return map[string]bool{
		// It scans what already shipped, which only the release it would block can fix.
		".github/workflows/ci-go.yaml:release-scan": true,
		// The test modules ship in nothing.
		".github/workflows/ci-go.yaml:test-audit": true,
	}
}

type workflow struct {
	Jobs map[string]struct {
		Name  string    `yaml:"name"`
		Needs needsList `yaml:"needs"`
		If    string    `yaml:"if"`
	} `yaml:"jobs"`
}

// needs takes either a single job or a list of them.
type needsList []string

func (n *needsList) UnmarshalYAML(node *yaml.Node) error {
	var single string

	err := node.Decode(&single)
	if err == nil {
		*n = needsList{single}

		return nil
	}

	var many []string

	err = node.Decode(&many)
	if err != nil {
		return fmt.Errorf("decode needs: %w", err)
	}

	*n = many

	return nil
}

// A job missing from the result job's needs would fail without blocking the merge, which
// is the whole failure mode the aggregate check exists to prevent.
func TestGatedWorkflowsFanEveryJobIntoTheResultJob(t *testing.T) {
	t.Parallel()

	for _, name := range gatedWorkflows() {
		content, err := os.ReadFile(filepath.Join("..", "..", name)) //nolint:gosec // a tracked repository path
		if err != nil {
			t.Errorf("read %s: %v", name, err)

			continue
		}

		var parsed workflow

		err = yaml.Unmarshal(content, &parsed)
		if err != nil {
			t.Errorf("parse %s: %v", name, err)

			continue
		}

		result, ok := parsed.Jobs["result"]
		if !ok {
			t.Errorf("%s has no result job to act as the required check", name)

			continue
		}

		// Without always() the check is skipped when an upstream job fails, and a skipped
		// required check counts as a pass.
		if result.If != "always()" {
			t.Errorf("%s result job must be if: always(), got %q", name, result.If)
		}

		checkResultNeeds(t, name, parsed, result.Needs)
	}
}

func checkResultNeeds(t *testing.T, name string, parsed workflow, needs needsList) {
	t.Helper()

	needed := make(map[string]bool, len(needs))
	for _, job := range needs {
		needed[job] = true
	}

	for id := range parsed.Jobs {
		advisory := advisoryJobs()[name+":"+id]

		switch {
		case id == "result":
		case advisory && needed[id]:
			t.Errorf("%s job %q is advisory, yet the result job needs it, so it blocks a merge", name, id)
		case !advisory && !needed[id]:
			t.Errorf("%s job %q is not in the result job's needs, so it cannot block a merge", name, id)
		}
	}
}

// tag-release.yaml tags only a tree on which tested-release.sh found every required
// check passed, so its list must name exactly the gated workflows' result jobs.
func TestTestedReleaseRequiresExactlyTheGatedResultJobs(t *testing.T) {
	t.Parallel()

	required := requiredChecks(t)
	results := make([]string, 0, len(gatedWorkflows()))

	for _, name := range gatedWorkflows() {
		content, err := os.ReadFile(filepath.Join("..", "..", name)) //nolint:gosec // a tracked repository path
		if err != nil {
			t.Fatal(err)
		}

		var parsed workflow

		err = yaml.Unmarshal(content, &parsed)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		results = append(results, parsed.Jobs["result"].Name)
	}

	slices.Sort(required)
	slices.Sort(results)

	if !slices.Equal(required, results) {
		t.Errorf("tested-release.sh requires %q; the gated workflows' result jobs are %q", required, results)
	}
}

// requiredChecks lists the check names tested-release.sh requires.
func requiredChecks(t *testing.T) []string {
	t.Helper()

	script := readFile(t, filepath.Join("..", "..", ".github", "scripts", "tested-release.sh"))

	listed := regexp.MustCompile(`(?m)^REQUIRED=\((.*)\)$`).FindStringSubmatch(script)
	if listed == nil {
		t.Fatal("tested-release.sh has no REQUIRED=(...) line")
	}

	quoted := regexp.MustCompile(`"([^"]+)"`).FindAllStringSubmatch(listed[1], -1)
	required := make([]string, 0, len(quoted))

	for _, match := range quoted {
		required = append(required, match[1])
	}

	return required
}

// GitHub and tested-release.sh know a check only by its name, so a second job of the same
// name could pass in the required one's place.
func TestEachRequiredCheckIsTheNameOfOneJobInOneWorkflow(t *testing.T) {
	t.Parallel()

	jobs := map[string][]string{}

	for _, file := range workflowFiles(t) {
		var parsed workflow

		err := yaml.Unmarshal([]byte(readFile(t, file)), &parsed)
		if err != nil {
			t.Fatalf("parse %s: %v", file, err)
		}

		for id, job := range parsed.Jobs {
			name := job.Name
			if name == "" {
				name = id
			}

			jobs[name] = append(jobs[name], filepath.Base(file)+":"+id)
		}
	}

	for _, check := range requiredChecks(t) {
		if len(jobs[check]) != 1 {
			t.Errorf("the required check %q is the name of jobs %q, want exactly one", check, jobs[check])
		}
	}
}

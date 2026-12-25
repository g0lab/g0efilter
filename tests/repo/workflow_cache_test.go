package repo_test

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

type cachedJob struct {
	Environment any `yaml:"environment"`
	Permissions any `yaml:"permissions"`
	Steps       []struct {
		Uses string         `yaml:"uses"`
		With map[string]any `yaml:"with"`
	} `yaml:"steps"`
}

type cachedWorkflow struct {
	Permissions any                  `yaml:"permissions"`
	Jobs        map[string]cachedJob `yaml:"jobs"`
}

// privileged reports whether a job holds a protected environment's secrets or a token that
// can write anything. A job's own permissions replace the workflow's, whole.
func (w cachedWorkflow) privileged(job cachedJob) bool {
	permissions := job.Permissions
	if permissions == nil {
		permissions = w.Permissions
	}

	return job.Environment != nil || len(topLevelWrites(permissions)) > 0
}

// buildCacheInput matches a Docker build action restoring from GitHub's cache, as an input
// of its own or a line of bake's set.
var buildCacheInput = regexp.MustCompile(`(?m)cache-from=.*type=gha`)

// restoresCache reports whether action restores a cache; setup-go, setup-node and the
// golangci-lint action do unless told not to.
func restoresCache(action string, with map[string]any) bool {
	switch action {
	case "actions/cache", "actions/cache/restore":
		return true
	case "actions/setup-go", "actions/setup-node":
		return with["cache"] != false && with["package-manager-cache"] != false
	case "golangci/golangci-lint-action":
		return with["skip-cache"] != true
	}

	for name, value := range with {
		if buildCacheInput.MatchString(fmt.Sprintf("%s=%v", name, value)) {
			return true
		}
	}

	return false
}

// restores names the first step that restores a cache.
func (j cachedJob) restores() string {
	for _, step := range j.Steps {
		if action, _, _ := strings.Cut(step.Uses, "@"); restoresCache(action, step.With) {
			return action
		}
	}

	return ""
}

// Any job that runs on main can write a cache every later job restores, so one bad
// dependency there would reach what a privileged job signs or publishes.
func TestNoPrivilegedJobRestoresACache(t *testing.T) {
	t.Parallel()

	privileged := 0

	for _, name := range workflowFiles(t) {
		var parsed cachedWorkflow

		err := yaml.Unmarshal([]byte(readFile(t, name)), &parsed)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		for id, job := range parsed.Jobs {
			if !parsed.privileged(job) {
				continue
			}

			privileged++

			if action := job.restores(); action != "" {
				t.Errorf("%s job %q is privileged and restores a cache with %s", filepath.Base(name), id, action)
			}
		}
	}

	if privileged == 0 {
		t.Error("found no privileged job, so this checks nothing")
	}
}

func TestAPrivilegedJobIsFoundHoweverItsPermissionsAreGranted(t *testing.T) {
	t.Parallel()

	const job = "\njobs:\n  a:\n    steps: []\n"

	for name, tc := range map[string]struct {
		workflow string
		want     bool
	}{
		"read only":                      {"permissions:\n  contents: read" + job, false},
		"inherited write":                {"permissions:\n  packages: write" + job, true},
		"inherited write-all":            {"permissions: write-all" + job, true},
		"nothing declared":               {job, true},
		"any scope's write":              {"permissions: {}" + job + "    permissions:\n      actions: write\n", true},
		"a job that drops what it had":   {"permissions: write-all" + job + "    permissions: {}\n", false},
		"a protected environment":        {"permissions: {}" + job + "    environment: release\n", true},
		"an environment written in full": {"permissions: {}" + job + "    environment:\n      name: release\n", true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var parsed cachedWorkflow

			err := yaml.Unmarshal([]byte(tc.workflow), &parsed)
			if err != nil {
				t.Fatal(err)
			}

			if got := parsed.privileged(parsed.Jobs["a"]); got != tc.want {
				t.Errorf("privileged = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEveryWayAStepRestoresACacheIsFound(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		step string
		want bool
	}{
		"the cache action":         {"uses: actions/cache@0123", true},
		"setup-go by default":      {"uses: actions/setup-go@0123", true},
		"setup-go with none":       {"uses: actions/setup-go@0123\n  with:\n    cache: false", false},
		"golangci-lint by default": {"uses: golangci/golangci-lint-action@0123", true},
		"a build's cache-from":     {"uses: docker/build-push-action@0123\n  with:\n    cache-from: type=gha", true},
		"a bake's set":             {"uses: docker/bake-action@0123\n  with:\n    set: |\n      a.cache-from=type=gha", true},
		"a build that only saves":  {"uses: docker/build-push-action@0123\n  with:\n    cache-to: type=gha", false},
		"a checkout":               {"uses: actions/checkout@0123", false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var job cachedJob

			err := yaml.Unmarshal([]byte("steps:\n- "+tc.step+"\n"), &job)
			if err != nil {
				t.Fatal(err)
			}

			if got := job.restores() != ""; got != tc.want {
				t.Errorf("restores a cache = %v, want %v", got, tc.want)
			}
		})
	}
}

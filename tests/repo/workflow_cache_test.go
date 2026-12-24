package repo_test

import (
	"path/filepath"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

type cachedJob struct {
	Environment string            `yaml:"environment"`
	Permissions map[string]string `yaml:"permissions"`
	Steps       []struct {
		Uses string         `yaml:"uses"`
		With map[string]any `yaml:"with"`
	} `yaml:"steps"`
}

// privileged reports whether a job holds a protected environment's secrets or can sign,
// publish or push.
func (j cachedJob) privileged() bool {
	return j.Environment != "" || j.Permissions["id-token"] == "write" ||
		j.Permissions["contents"] == "write" || j.Permissions["packages"] == "write"
}

// restores names the first step that restores a cache; setup-go and setup-node do by default.
func (j cachedJob) restores() string {
	for _, step := range j.Steps {
		action, _, _ := strings.Cut(step.Uses, "@")

		switch action {
		case "actions/cache", "actions/cache/restore":
			return action
		case "actions/setup-go", "actions/setup-node":
			if step.With["cache"] != false && step.With["package-manager-cache"] != false {
				return action
			}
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
		var parsed struct {
			Jobs map[string]cachedJob `yaml:"jobs"`
		}

		err := yaml.Unmarshal([]byte(readFile(t, name)), &parsed)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}

		for id, job := range parsed.Jobs {
			if !job.privileged() {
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

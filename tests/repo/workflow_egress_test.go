package repo_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

type workflowStep struct {
	Uses string `yaml:"uses"`
}

// scorecardActions are the only actions api.scorecard.dev accepts in the job that runs
// ossf/scorecard-action when it publishes; g0efilter cannot be among them.
func scorecardActions() []string {
	return []string{
		"actions/checkout", "ossf/scorecard-action", "actions/upload-artifact",
		"github/codeql-action/upload-sarif", "step-security/harden-runner",
	}
}

// filtersEgress reports whether a job runs g0efilter, as the published action or this one.
func filtersEgress(steps []workflowStep) bool {
	return slices.ContainsFunc(steps, func(step workflowStep) bool {
		return strings.HasPrefix(step.Uses, "g0lab/g0efilter@") || step.Uses == "./"
	})
}

// publishesScorecard reports whether a job is the Scorecard job, the one job allowed to
// skip the filter: it runs ossf/scorecard-action and only actions the API accepts.
func publishesScorecard(steps []workflowStep) bool {
	runs := false

	for _, step := range steps {
		action, _, pinned := strings.Cut(step.Uses, "@")
		if !pinned || !slices.Contains(scorecardActions(), action) {
			return false
		}

		runs = runs || action == "ossf/scorecard-action"
	}

	return runs
}

func TestOnlyTheScorecardJobMaySkipTheEgressFilter(t *testing.T) {
	t.Parallel()

	scorecard := workflowStep{"ossf/scorecard-action@0123"}
	checkout := workflowStep{"actions/checkout@0123"}

	for name, tc := range map[string]struct {
		steps []workflowStep
		want  bool
	}{
		"the Scorecard job":                  {[]workflowStep{checkout, scorecard}, true},
		"a job that never runs Scorecard":    {[]workflowStep{checkout}, false},
		"Scorecard beside another action":    {[]workflowStep{scorecard, {"actions/setup-go@0123"}}, false},
		"Scorecard beside a run step":        {[]workflowStep{scorecard, {""}}, false},
		"an allowed action under a new name": {[]workflowStep{scorecard, {"actions/checkout-x@0123"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			if got := publishesScorecard(tc.steps); got != tc.want {
				t.Errorf("publishesScorecard = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEveryWorkflowJobFiltersEgress(t *testing.T) {
	t.Parallel()

	type step = workflowStep

	type job struct {
		// Uses calls a reusable workflow, whose own jobs this test checks.
		Uses  string `yaml:"uses"`
		Steps []step `yaml:"steps"`
	}

	type workflow struct {
		Jobs map[string]job `yaml:"jobs"`
	}

	for _, name := range workflowFiles(t) {
		content, err := os.ReadFile(name) //nolint:gosec // paths come from the fixed workflow glob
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

		for id, job := range parsed.Jobs {
			if strings.HasPrefix(job.Uses, "./.github/workflows/") {
				continue
			}

			if !filtersEgress(job.Steps) && !publishesScorecard(job.Steps) {
				t.Errorf("%s job %q does not run g0efilter", filepath.Base(name), id)
			}
		}
	}
}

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

const filterAction = "g0lab/g0efilter@"

var (
	filterImage     = regexp.MustCompile(`^docker\.io/g0lab/g0efilter:(v\d+\.\d+\.\d+)@sha256:[0-9a-f]{64}$`)
	releaseComment  = regexp.MustCompile(`^#\s*(v\d+\.\d+\.\d+)$`)
	workflowUses    = regexp.MustCompile(`(?m)^\s*(?:-\s*)?uses:\s*([^\s#]+)`)
	commitSHA       = regexp.MustCompile(`^[0-9a-f]{40}$`)
	containerDigest = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)
)

func actionIsPinned(action string) bool {
	if strings.HasPrefix(action, "./") {
		return true
	}

	if strings.HasPrefix(action, "docker://") {
		return containerDigest.MatchString(action)
	}

	_, sha, found := strings.CutLast(action, "@")

	return found && commitSHA.MatchString(sha)
}

func TestWorkflowActionsArePinnedToCommits(t *testing.T) {
	t.Parallel()

	for _, name := range trackedFiles(t) {
		if !strings.HasPrefix(name, ".github/") && name != "action.yml" {
			continue
		}

		extension := filepath.Ext(name)
		if extension != ".yml" && extension != ".yaml" {
			continue
		}

		content, err := os.ReadFile(filepath.Join("..", "..", name)) //nolint:gosec // a tracked repository path
		if err != nil {
			t.Errorf("read %s: %v", name, err)

			continue
		}

		for _, match := range workflowUses.FindAllStringSubmatch(string(content), -1) {
			action := match[1]
			if !actionIsPinned(action) {
				t.Errorf("%s uses %s; pin external actions to a full commit SHA", name, action)
			}
		}
	}
}

func TestWorkflowActionPinPattern(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		action string
		want   bool
	}{
		{"commit", "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1", true},
		{"tag", "actions/checkout@v7", false},
		{"local", "./.github/actions/local", true},
		{"container tag", "docker://alpine:3.24", false},
		{"container digest", "docker://alpine@sha256:" + strings.Repeat("a", 64), true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			if got := actionIsPinned(tc.action); got != tc.want {
				t.Errorf("pin validation = %t, want %t", got, tc.want)
			}
		})
	}
}

// filterStep is a workflow step that runs the released g0efilter action.
type filterStep struct {
	release, image string
}

// filterSteps walks a workflow's YAML for steps using the released action.
func filterSteps(node *yaml.Node) []filterStep {
	var steps []filterStep

	if step, ok := readFilterStep(node); ok {
		steps = append(steps, step)
	}

	for _, child := range node.Content {
		steps = append(steps, filterSteps(child)...)
	}

	return steps
}

// readFilterStep reads the release from the comment beside a step's commit pin and
// the image from its inputs, reporting whether the step uses the released action.
func readFilterStep(node *yaml.Node) (filterStep, bool) {
	step, uses := filterStep{}, false

	if node.Kind != yaml.MappingNode {
		return step, false
	}

	for i := 0; i+1 < len(node.Content); i += 2 {
		key, value := node.Content[i], node.Content[i+1]

		switch {
		case key.Value == "uses" && strings.HasPrefix(value.Value, filterAction):
			uses = true

			if match := releaseComment.FindStringSubmatch(strings.TrimSpace(value.LineComment)); match != nil {
				step.release = match[1]
			}
		case key.Value == "with" && value.Kind == yaml.MappingNode:
			step.image = inputValue(value, "image")
		}
	}

	return step, uses
}

func inputValue(with *yaml.Node, name string) string {
	for i := 0; i+1 < len(with.Content); i += 2 {
		if with.Content[i].Value == name {
			return with.Content[i+1].Value
		}
	}

	return ""
}

// filterImagePins is what Renovate reads from content for the filter image.
func filterImagePins(t *testing.T, name, content string) []renovatePin {
	t.Helper()

	var pins []renovatePin

	for _, manager := range readRenovateConfig(t).CustomManagers {
		if !slices.ContainsFunc(manager.ManagerFilePatterns, func(p string) bool {
			return compileRenovatePattern(t, p).MatchString(name)
		}) {
			continue
		}

		for _, s := range manager.MatchStrings {
			re := regexp.MustCompile(strings.ReplaceAll(s, "(?<", "(?P<"))
			for _, match := range re.FindAllStringSubmatch(content, -1) {
				if pin := pinFromMatch(re, match); pin.depName == "docker.io/g0lab/g0efilter" {
					pins = append(pins, pin)
				}
			}
		}
	}

	return pins
}

// A step naming no image runs what its action picks, :latest for a commit pin, so each
// pins its action's own release by digest, in a form Renovate reads.
func TestEveryFilterStepPinsTheImageOfItsActionsRelease(t *testing.T) {
	t.Parallel()

	found := 0

	for _, path := range workflowFiles(t) {
		name := ".github/workflows/" + filepath.Base(path)
		content := readFile(t, path)

		var root yaml.Node

		err := yaml.Unmarshal([]byte(content), &root)
		if err != nil {
			t.Errorf("parse %s: %v", name, err)

			continue
		}

		steps := filterSteps(&root)
		found += len(steps)

		for _, step := range steps {
			match := filterImagePattern(step.image)

			switch {
			case step.release == "":
				t.Errorf("%s: a g0efilter step's commit pin carries no '# vX.Y.Z' comment", name)
			case match == "":
				t.Errorf("%s: a g0efilter step runs image %q; pin docker.io/g0lab/g0efilter:%s@sha256:...",
					name, step.image, step.release)
			case match != step.release:
				t.Errorf("%s: a g0efilter step runs action %s with image %s; keep them one release",
					name, step.release, match)
			}
		}

		if pins := filterImagePins(t, name, content); len(pins) != len(steps) {
			t.Errorf("%s has %d g0efilter steps but Renovate reads %d image pins: %+v", name, len(steps), len(pins), pins)
		}
	}

	if found == 0 {
		t.Fatal("found no g0efilter steps; the walk is broken")
	}
}

func filterImagePattern(image string) string {
	if match := filterImage.FindStringSubmatch(image); match != nil {
		return match[1]
	}

	return ""
}

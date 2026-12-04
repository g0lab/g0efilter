package repo_test

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

var (
	releaseImage    = regexp.MustCompile(`(?m)^\s*'([a-z0-9-]+)\|([^|]+)\|([^|]+)\|[^']*'$`)
	releaseBinaries = regexp.MustCompile(`(?m)^BINARIES=\(([^)]*)\)$`)
	prebuiltCopy    = regexp.MustCompile(`(?m)^COPY \$\{TARGETPLATFORM\}/(\S+) `)
)

type releaseCommit struct {
	SHA     string  `json:"sha"`
	Message string  `json:"message"`
	Login   *string `json:"login"`
}

// releaseNotes runs scripts/release-notes.jq as release.sh does, on commits given
// one JSON object per line, as gh api --paginate --jq prints them.
func releaseNotes(t *testing.T, commits []releaseCommit) string {
	t.Helper()

	jq, err := exec.LookPath("jq")
	if err != nil {
		t.Fatalf("jq is required: %v", err)
	}

	var in bytes.Buffer

	for _, c := range commits {
		line, err := json.Marshal(c)
		if err != nil {
			t.Fatalf("marshal %+v: %v", c, err)
		}

		in.Write(append(line, '\n'))
	}

	//nolint:gosec // jq from PATH with fixed arguments
	cmd := exec.CommandContext(t.Context(), jq, "-s", "-j", "-f", filepath.Join("..", "..", "scripts", "release-notes.jq"))
	cmd.Stdin = &in

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("release-notes.jq: %v", err)
	}

	return string(out)
}

// Earlier releases' notes, which GoReleaser wrote, set the format: subjects sorted,
// each listed under the first group whose pattern it matches.
func TestReleaseNotesSortCommitsIntoTheFirstGroupTheyMatch(t *testing.T) {
	t.Parallel()

	commits := []releaseCommit{
		{"c1", "fix: refuse an empty policy", new("example-dev")},
		{"c2", "feat(api)!: drop the v1 routes\n\nBREAKING CHANGE: the body is ignored.", new("example-dev")},
		{"c3", "test: cover the parser", new("example-dev")},
		{"c4", "Merge pull request #7 from example/topic", new("example-dev")},
		{"c5", "chore(deps): update module example.com/lib to v1.2.0", new("example-bot[bot]")},
		{"c6", "docs: explain the grants", nil},
		{"c7", "security: pin the base image", new("example-dev")},
		{"c8", "feat: add a health endpoint", new("example-dev")},
		{"c9", "refactor: split the loader", new("example-dev")},
		{"c10", "Style: wrap long lines", new("example-dev")},
		{"c11", "fix the merge conflict in the docs", new("example-dev")},
		{"c12", "feature: not a conventional prefix", new("example-dev")},
		{"c13", "perf: cache the rule set", nil},
		{"c14", "CI: run on arm64", new("example-dev")},
	}

	want := strings.Join([]string{
		"## Changelog",
		"### Added",
		"* c2: feat(api)!: drop the v1 routes (@example-dev)",
		"* c8: feat: add a health endpoint (@example-dev)",
		"### Security",
		"* c7: security: pin the base image (@example-dev)",
		"### Fixed",
		"* c1: fix: refuse an empty policy (@example-dev)",
		"### Changed",
		"* c5: chore(deps): update module example.com/lib to v1.2.0 (@example-bot[bot])",
		"* c13: perf: cache the rule set",
		"* c9: refactor: split the loader (@example-dev)",
		"### Documentation",
		"* c6: docs: explain the grants",
		"### Other",
		"* c12: feature: not a conventional prefix (@example-dev)",
	}, "\n") + "\n\n"

	if got := releaseNotes(t, commits); got != want {
		t.Errorf("notes:\n%s\nwant:\n%s", got, want)
	}
}

func TestReleaseNotesWithNoCommitsHoldOnlyTheHeading(t *testing.T) {
	t.Parallel()

	if got := releaseNotes(t, nil); got != "## Changelog\n\n" {
		t.Errorf("notes = %q, want only the heading", got)
	}
}

// Each refusal comes before anything is built, pushed or published.
func TestReleaseRefusesAnythingButAStepAndAPlainTag(t *testing.T) {
	t.Parallel()

	for name, args := range map[string][]string{
		"no arguments":              nil,
		"no tag":                    {"artifacts"},
		"an unknown step":           {"deploy", "v1.2.3"},
		"a prerelease tag":          {"artifacts", "v1.2.3-rc.1"},
		"a tag without the v":       {"images", "1.2.3"},
		"a leading zero":            {"publish", "v01.2.3"},
		"a two-part version":        {"artifacts", "v1.2"},
		"an extra argument":         {"artifacts", "v1.2.3", "extra"},
		"a tag with a newline":      {"publish", "v1.2.3\nv1.2.4"},
		"a tag that does not exist": {"artifacts", "v999.999.999"},
		"a draft with digests":      {"draft", "v1.2.3", "{}"},
		"a verify without digests":  {"verify", "v1.2.3"},
		"a promote with extras":     {"promote", "v1.2.3", "{}", "extra"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, nil, "scripts/release.sh", args...)
			if code != 1 || !strings.Contains(out, "::error::release:") {
				t.Errorf("exit %d, output %q; want exit 1 with an ::error::", code, out)
			}
		})
	}
}

// release.sh lays each image's context out with the binaries its Containerfile's
// prebuilt stage copies, all of which it builds; a mismatch fails only at release.
func TestReleaseImagesHoldWhatTheirContainerfilesCopy(t *testing.T) {
	t.Parallel()

	script := readFile(t, filepath.Join("..", "..", "scripts", "release.sh"))

	built := releaseBinaries.FindStringSubmatch(script)
	if built == nil {
		t.Fatal("release.sh defines no BINARIES list")
	}

	var binaries []string

	for entry := range strings.FieldsSeq(built[1]) {
		_, binary, _ := strings.Cut(entry, ":")
		binaries = append(binaries, binary)
	}

	images := releaseImage.FindAllStringSubmatch(script, -1)
	if len(images) < 2 {
		t.Fatalf("release.sh lists %d images; the pattern no longer matches", len(images))
	}

	for _, image := range images {
		name, containerfile, inContext := image[1], image[2], strings.Fields(image[3])

		var copied []string
		for _, match := range prebuiltCopy.FindAllStringSubmatch(readFile(t, filepath.Join("..", "..", containerfile)), -1) {
			copied = append(copied, match[1])
		}

		if !slices.Equal(copied, inContext) {
			t.Errorf("%s: %s copies %v, release.sh puts %v in its context", name, containerfile, copied, inContext)
		}

		for _, binary := range inContext {
			if !slices.Contains(binaries, binary) {
				t.Errorf("%s needs %s, which release.sh does not build", name, binary)
			}
		}
	}
}

// The digests verify and promote act on come from the images step's output; a set
// missing an image or holding anything but a sha256 digest is refused before git runs.
func TestReleaseRefusesImagesWithoutADigestForEveryImage(t *testing.T) {
	t.Parallel()

	good := "sha256:" + strings.Repeat("0a", 32)
	withFirst := func(digest string) string {
		return `{"g0efilter":{"digest":` + digest + `},"g0efilter-controller":{"digest":"` + good + `"}}`
	}

	for name, images := range map[string]string{
		"not JSON":          "g0efilter=" + good,
		"a list":            `["` + good + `"]`,
		"a missing image":   `{"g0efilter":{"digest":"` + good + `"}}`,
		"a short digest":    withFirst(`"sha256:0a"`),
		"a digest by tag":   withFirst(`"v1.2.3"`),
		"a number":          withFirst(`1`),
		"an uppercase hash": withFirst(`"sha256:` + strings.Repeat("0A", 32) + `"`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, nil, "scripts/release.sh", "promote", "v999.999.999", images)
			if code != 1 || !strings.Contains(out, "IMAGES holds no sha256 digest") {
				t.Errorf("exit %d, output %q; want the digests refused", code, out)
			}
		})
	}

	// A complete set passes, and the run stops only at the missing tag.
	complete := withFirst(`"` + good + `"`)

	out, code := runScript(t, nil, "scripts/release.sh", "verify", "v999.999.999", complete)
	if code != 1 || !strings.Contains(out, "there is no tag v999.999.999") {
		t.Errorf("exit %d, output %q; want the digests accepted and the missing tag refused", code, out)
	}
}

type releaseJob struct {
	Uses  string    `yaml:"uses"`
	Needs needsList `yaml:"needs"`
	Steps []struct {
		Run string `yaml:"run"`
	} `yaml:"steps"`
}

func releaseJobs(t *testing.T, name string) map[string]releaseJob {
	t.Helper()

	var parsed struct {
		Jobs map[string]releaseJob `yaml:"jobs"`
	}

	err := yaml.Unmarshal([]byte(readFile(t, filepath.Join("..", "..", ".github", "workflows", name))), &parsed)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}

	return parsed.Jobs
}

// releaseSteps maps each release.sh step to the jobs, and their step indexes, that run it.
func releaseSteps(jobs map[string]releaseJob) map[string]map[string]int {
	found := map[string]map[string]int{}

	for id, job := range jobs {
		for i, step := range job.Steps {
			action, ok := strings.CutPrefix(step.Run, "scripts/release.sh ")
			if !ok {
				continue
			}

			action, _, _ = strings.Cut(action, " ")
			if found[action] == nil {
				found[action] = map[string]int{}
			}

			found[action][id] = i
		}
	}

	return found
}

// Users follow the published release, vMAJOR and latest, so those move in one job,
// after verify, and only once every job that builds, signs or uploads has passed.
func TestReleasePublishesOnlyOnceEverythingElseHasPassed(t *testing.T) {
	t.Parallel()

	jobs := releaseJobs(t, "release-build.yaml")
	steps := releaseSteps(jobs)

	if len(steps["publish"]) != 1 {
		t.Fatalf("release.sh publish runs in jobs %v, want exactly one", steps["publish"])
	}

	var publisher string
	for id := range steps["publish"] {
		publisher = id
	}

	last := -1

	for _, action := range []string{"verify", "publish", "promote"} {
		at, ok := steps[action][publisher]
		if !ok || len(steps[action]) != 1 || at <= last {
			t.Errorf("release.sh %s runs in %v, want once in %s, after the steps before it", action, steps[action], publisher)
		}

		last = at
	}

	for _, id := range notAwaited(jobs, publisher) {
		t.Errorf("the %s job does not need %s, so it could publish before %s passes", publisher, id, id)
	}
}

// notAwaited lists the jobs that neither job needs nor wait for it themselves.
func notAwaited(jobs map[string]releaseJob, job string) []string {
	var missing []string

	for id := range jobs {
		if id != job && !slices.Contains(jobs[id].Needs, job) && !slices.Contains(jobs[job].Needs, id) {
			missing = append(missing, id)
		}
	}

	return missing
}

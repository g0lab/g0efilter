package repo_test

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

var (
	workflowGoPattern = regexp.MustCompile(`(?m)^\s*go-version:\s*'?([^'\s]+)'?\s*$`)
	golangImageRef    = regexp.MustCompile(`golang:\d`)
	builderPattern    = regexp.MustCompile(`(?m)^FROM (?:--platform=\S+ )?golang:(([^-\s]+)\S*)`)
	exactPatch        = regexp.MustCompile(`^\d+\.\d+\.\d+$`)
	// The files Renovate's dockerfile manager reads by default (lib/modules/manager/dockerfile).
	dockerfileName = regexp.MustCompile(`(^|/|\.)([Dd]ocker|[Cc]ontainer)file$|(^|/)([Dd]ocker|[Cc]ontainer)file[^/]*$`)
	ignoredDir     = regexp.MustCompile(`^\*\*/([^/*]+)/\*\*$`)
)

func workflowFiles(t *testing.T) []string {
	t.Helper()

	// Both extensions, so a stale pin in a .yml workflow cannot hide from the glob.
	files := globAll(t, filepath.Join("..", "..", ".github", "workflows"), "*.yaml", "*.yml")

	if len(files) == 0 {
		t.Fatal("no workflows found; the glob no longer matches")
	}

	return files
}

func globAll(t *testing.T, dir string, patterns ...string) []string {
	t.Helper()

	sets := make([][]string, 0, len(patterns))

	for _, pattern := range patterns {
		matches, err := filepath.Glob(filepath.Join(dir, pattern))
		if err != nil {
			t.Fatalf("glob %s: %v", pattern, err)
		}

		sets = append(sets, matches)
	}

	return slices.Concat(sets...)
}

// mayPinBuilder keeps the walk to regular build files, so binaries, artifacts, devices
// and pipes are never read.
func mayPinBuilder(entry fs.DirEntry) bool {
	if !entry.Type().IsRegular() {
		return false
	}

	return slices.ContainsFunc([]string{"Containerfile*", "Dockerfile*", "*.yaml", "*.yml", "*.md", "*.sh"},
		func(pattern string) bool {
			matched, _ := filepath.Match(pattern, entry.Name())

			return matched
		})
}

type builderImage struct {
	tag     string
	version string
}

// builderImages walks the repository rather than a list of files, so a new golang
// pin cannot escape these checks, and fails on any reference it cannot parse.
func builderImages(t *testing.T) map[string][]builderImage {
	t.Helper()

	images := make(map[string][]builderImage)

	err := filepath.WalkDir(filepath.Join("..", ".."), func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if entry.IsDir() {
			if slices.Contains([]string{".git", ".claude", "node_modules", "dist"}, entry.Name()) {
				return filepath.SkipDir
			}

			return nil
		}

		if !mayPinBuilder(entry) {
			return nil
		}

		content := readFile(t, path)

		refs := len(golangImageRef.FindAllStringIndex(content, -1))
		if refs == 0 {
			return nil
		}

		matches := builderPattern.FindAllStringSubmatch(content, -1)
		if len(matches) != refs {
			t.Errorf("%s references a golang image outside a FROM line these checks parse", path)
		}

		for _, match := range matches {
			images[path] = append(images[path], builderImage{tag: match[1], version: match[2]})
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}

	if len(images) < 2 {
		t.Fatalf("expected at least two golang builders, found %d; the pattern no longer matches", len(images))
	}

	return images
}

// workflowGoVersions maps each workflow that pins a Go version to that version.
func workflowGoVersions(t *testing.T) map[string]string {
	t.Helper()

	pins := make(map[string]string)

	for _, workflow := range workflowFiles(t) {
		match := workflowGoPattern.FindStringSubmatch(readFile(t, workflow))
		if match == nil {
			continue
		}

		pins[filepath.Base(workflow)] = match[1]
	}

	if len(pins) == 0 {
		t.Fatal("no workflow pins a Go version; releases would build with whatever the runner ships")
	}

	return pins
}

// releaseGoVersion is the toolchain the release is built with. Modules keep a
// lower go directive on purpose, so the binary still builds with an older Go.
func releaseGoVersion(t *testing.T) string {
	t.Helper()

	pins := workflowGoVersions(t)

	version, ok := pins["release-build.yaml"]
	if !ok {
		t.Fatal("release-build.yaml does not pin a Go version")
	}

	return version
}

// A floating minor makes the release toolchain whatever the runner resolves on
// the day, so the same tag rebuilt later is not the same build.
func TestWorkflowGoVersionsArePinnedToAPatch(t *testing.T) {
	t.Parallel()

	for workflow, version := range workflowGoVersions(t) {
		if !exactPatch.MatchString(version) {
			t.Errorf("%s pins Go %q, want an exact patch such as 1.26.6", workflow, version)
		}
	}
}

func TestWorkflowGoVersionsAgree(t *testing.T) {
	t.Parallel()

	pins := workflowGoVersions(t)
	want := releaseGoVersion(t)

	names := make([]string, 0, len(pins))
	for name := range pins {
		names = append(names, name)
	}

	sort.Strings(names)

	for _, name := range names {
		if pins[name] != want {
			t.Errorf("%s pins Go %s, want %s to match release-build.yaml", name, pins[name], want)
		}
	}
}

// Renovate matches the customManager that owns the setup-go pins by file pattern, so
// a workflow it does not match silently keeps a stale Go version through a bump.
func TestRenovateCoversEveryWorkflowGoPin(t *testing.T) {
	t.Parallel()

	managers := goVersionManagers(t)

	for workflow := range workflowGoVersions(t) {
		path := ".github/workflows/" + workflow

		if !slices.ContainsFunc(managers, func(m goVersionManager) bool { return m.reads(path) }) {
			t.Errorf("%s pins a Go version but no Renovate managerFilePatterns entry matches it", path)
		}
	}
}

// goVersionManager is a customManager resolving the Go toolchain version, compiled: the
// files it reads and the pins it finds in them.
type goVersionManager struct {
	depName     string
	files, pins []*regexp.Regexp
}

func goVersionManagers(t *testing.T) []goVersionManager {
	t.Helper()

	var managers []goVersionManager

	for _, manager := range readRenovateConfig(t).CustomManagers {
		if manager.DatasourceTemplate != "golang-version" {
			continue
		}

		if strategy := manager.MatchStringsStrategy; strategy != "" && strategy != "any" {
			t.Fatalf("a golang-version customManager uses matchStringsStrategy %q, which this test does not model", strategy)
		}

		if manager.DepNameTemplate == "" {
			t.Fatal("a golang-version customManager has no depNameTemplate, which this test needs")
		}

		m := goVersionManager{depName: manager.DepNameTemplate}

		for _, pattern := range manager.ManagerFilePatterns {
			m.files = append(m.files, compileRenovatePattern(t, pattern))
		}

		for _, match := range manager.MatchStrings {
			re, err := regexp.Compile(match)
			if err != nil {
				t.Fatalf("compile matchString %q: %v", match, err)
			}

			m.pins = append(m.pins, re)
		}

		managers = append(managers, m)
	}

	if len(managers) == 0 {
		t.Fatal("no Renovate customManager resolves the Go toolchain version")
	}

	return managers
}

func (m goVersionManager) reads(name string) bool {
	return slices.ContainsFunc(m.files, func(p *regexp.Regexp) bool { return p.MatchString(name) })
}

// pinsIn is each pin m finds in name, every match its own update, as Renovate's default
// matchStringsStrategy treats them.
func (m goVersionManager) pinsIn(t *testing.T, name string) []renovateDep {
	t.Helper()

	content := readFile(t, filepath.Join("..", "..", name))

	var pins []renovateDep

	for _, re := range m.pins {
		for range re.FindAllStringIndex(content, -1) {
			pins = append(pins, renovateDep{manager: "custom.regex", datasource: "golang-version", name: m.depName, file: name})
		}
	}

	return pins
}

// renovateIgnores reads ignorePaths as the **/DIR/** globs renovate.json lists, and fails
// on any other shape rather than misread it.
func renovateIgnores(t *testing.T, ignorePaths []string, name string) bool {
	t.Helper()

	for _, pattern := range ignorePaths {
		match := ignoredDir.FindStringSubmatch(pattern)
		if match == nil {
			t.Fatalf("ignorePaths entry %q is not a **/DIR/** glob this test can read", pattern)
		}

		if strings.Contains("/"+name, "/"+match[1]+"/") {
			return true
		}
	}

	return false
}

// goToolchainPins is each Go pin Renovate moves in a release, found as it finds them: every
// golang-version manager match, and every golang FROM line its dockerfile manager reads.
func goToolchainPins(t *testing.T) []renovateDep {
	t.Helper()

	ignorePaths := readRenovateConfig(t).IgnorePaths
	managers := goVersionManagers(t)

	var pins []renovateDep

	for _, name := range trackedFiles(t) {
		if renovateIgnores(t, ignorePaths, name) {
			continue
		}

		for _, manager := range managers {
			if manager.reads(name) {
				pins = append(pins, manager.pinsIn(t, name)...)
			}
		}

		if dockerfileName.MatchString(name) {
			for range builderPattern.FindAllStringIndex(readFile(t, filepath.Join("..", "..", name)), -1) {
				pins = append(pins, renovateDep{manager: "dockerfile", datasource: "docker", name: "golang", file: name})
			}
		}
	}

	if !slices.ContainsFunc(pins, isBuilderImage) || !slices.ContainsFunc(pins, isVersionPin) {
		t.Fatalf("found %d Go pins, not both version pins and builder images; the count no longer finds them", len(pins))
	}

	return pins
}

func isBuilderImage(pin renovateDep) bool { return pin.datasource == "docker" }

func isVersionPin(pin renovateDep) bool { return pin.datasource == "golang-version" }

// Only the golang-version pins soak, and Renovate counts just the updates past theirs, so a
// release must wait for every pin or its group opens with the builder images alone.
func TestRenovateHoldsAGoReleaseUntilEveryPinHasSoaked(t *testing.T) {
	t.Parallel()

	rules := readRenovateRules(t)
	pins := goToolchainPins(t)

	for _, pin := range pins {
		for _, update := range []string{"minor", "patch"} {
			pin.updateType = update

			if group := renovateSetting(t, rules, pin, "groupName"); group != "go toolchain" {
				t.Errorf("a %s update of %s in %s joins group %v, want go toolchain", update, pin.name, pin.file, group)
			}

			if size := renovateSetting(t, rules, pin, "minimumGroupSize"); size != float64(len(pins)) {
				t.Errorf("a %s update of %s in %s waits for %v updates, want %d, one per Go pin",
					update, pin.name, pin.file, size, len(pins))
			}
		}
	}
}

// Renovate also refreshes the builder images' digest on its own, which no workflow pin
// follows, so a refresh must not wait for them.
func TestRenovateLetsABuilderDigestRefreshOpenWithoutTheWorkflowPins(t *testing.T) {
	t.Parallel()

	rules := readRenovateRules(t)
	builders := slices.DeleteFunc(goToolchainPins(t), isVersionPin)

	for _, pin := range builders {
		pin.updateType = "digest"

		if size, _ := renovateSetting(t, rules, pin, "minimumGroupSize").(float64); size > float64(len(builders)) {
			t.Errorf("a digest refresh of %s in %s waits for %v updates, but only the %d builder images move",
				pin.name, pin.file, size, len(builders))
		}
	}
}

// Renovate reads a pattern wrapped in slashes as a regex; anything else is a glob
// this test cannot reason about.
func compileRenovatePattern(t *testing.T, pattern string) *regexp.Regexp {
	t.Helper()

	if !strings.HasPrefix(pattern, "/") || !strings.HasSuffix(pattern, "/") {
		t.Fatalf("managerFilePatterns entry %q is a glob, not a regex", pattern)
	}

	compiled, err := regexp.Compile(strings.TrimSuffix(strings.TrimPrefix(pattern, "/"), "/"))
	if err != nil {
		t.Fatalf("compile %q: %v", pattern, err)
	}

	return compiled
}

// The builder images are the only Go pin outside the workflows, so a bump that
// misses them has to fail here rather than in a scan of a built image.
func TestBuilderImagesMatchTheReleaseToolchain(t *testing.T) {
	t.Parallel()

	want := releaseGoVersion(t)

	for path, images := range builderImages(t) {
		for _, image := range images {
			if image.version != want {
				t.Errorf("%s builds with golang:%s, want golang:%s", path, image.version, want)
			}
		}
	}
}

// The go directive stays below the release toolchain so the modules still build
// with an older Go; it must never be raised past it by accident.
func TestModuleGoDirectivesDoNotExceedTheReleaseToolchain(t *testing.T) {
	t.Parallel()

	want := releaseGoVersion(t)
	root := filepath.Join("..", "..")
	directive := regexp.MustCompile(`(?m)^go (\d+\.\d+\.\d+)$`)

	for _, module := range goModules() {
		match := directive.FindStringSubmatch(readFile(t, filepath.Join(root, module, "go.mod")))
		if match == nil {
			t.Errorf("%s/go.mod has no go directive", module)

			continue
		}

		if compareVersions(match[1], want) > 0 {
			t.Errorf("%s/go.mod requires Go %s, which the release toolchain %s cannot build",
				module, match[1], want)
		}
	}
}

func compareVersions(a, b string) int {
	aParts := regexp.MustCompile(`\.`).Split(a, -1)
	bParts := regexp.MustCompile(`\.`).Split(b, -1)

	for i := range min(len(aParts), len(bParts)) {
		if aParts[i] == bParts[i] {
			continue
		}

		if len(aParts[i]) != len(bParts[i]) {
			return len(aParts[i]) - len(bParts[i])
		}

		if aParts[i] < bParts[i] {
			return -1
		}

		return 1
	}

	return len(aParts) - len(bParts)
}

// Renovate's docker versioning only offers updates that keep the same tag
// suffix, so an alpine bump is manual and can leave one builder behind.
func TestBuilderImagesUseTheSameTag(t *testing.T) {
	t.Parallel()

	images := builderImages(t)

	paths := make([]string, 0, len(images))
	for path := range images {
		paths = append(paths, path)
	}

	sort.Strings(paths)

	want := images[paths[0]][0].tag

	for _, path := range paths {
		for _, image := range images[path] {
			if image.tag != want {
				t.Errorf("%s builds with golang:%s but %s uses golang:%s", path, image.tag, paths[0], want)
			}
		}
	}
}

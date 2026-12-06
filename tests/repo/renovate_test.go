package repo_test

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var (
	goRequire       = regexp.MustCompile(`(?m)^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]+/\S+)\s+v\S+`)
	renovateComment = regexp.MustCompile(`(?m)^\s*(?:#|//) renovate: `)
	ciLintVersion   = regexp.MustCompile(`(?m)^\s*GOLANGCI_LINT_VERSION:\s*'([^']+)'`)
)

type renovateConfig struct {
	CustomManagers []struct {
		ManagerFilePatterns []string `json:"managerFilePatterns"`
		MatchStrings        []string `json:"matchStrings"`
	} `json:"customManagers"`
	PackageRules []struct {
		Enabled           *bool    `json:"enabled"`
		MatchDatasources  []string `json:"matchDatasources"`
		MatchPackageNames []string `json:"matchPackageNames"`
	} `json:"packageRules"`
}

type renovatePin struct {
	datasource string
	depName    string
	version    string
	digest     string
}

func readRenovateConfig(t *testing.T) renovateConfig {
	t.Helper()

	var config renovateConfig

	err := json.Unmarshal([]byte(readFile(t, filepath.Join("..", "..", ".github", "renovate.json"))), &config)
	if err != nil {
		t.Fatalf("parse renovate.json: %v", err)
	}

	return config
}

// commentPins is what Renovate reads from name through the customManagers keyed on a
// "# renovate:" or "// renovate:" comment, so a pin it cannot parse shows up as a missing one.
func commentPins(t *testing.T, name string) []renovatePin {
	t.Helper()

	content := readFile(t, filepath.Join("..", "..", name))

	var pins []renovatePin

	for _, manager := range readRenovateConfig(t).CustomManagers {
		if !slices.ContainsFunc(manager.ManagerFilePatterns, func(p string) bool {
			return compileRenovatePattern(t, p).MatchString(name)
		}) {
			continue
		}

		for _, s := range manager.MatchStrings {
			if !strings.HasPrefix(s, "# renovate: ") && !strings.HasPrefix(s, "// renovate: ") {
				continue
			}

			// Renovate's named groups are (?<name>), Go's (?P<name>).
			re := regexp.MustCompile(strings.ReplaceAll(s, "(?<", "(?P<"))
			for _, match := range re.FindAllStringSubmatch(content, -1) {
				pins = append(pins, pinFromMatch(re, match))
			}
		}
	}

	return pins
}

func pinFromMatch(re *regexp.Regexp, match []string) renovatePin {
	var pin renovatePin

	for i, group := range re.SubexpNames() {
		switch group {
		case "datasource":
			pin.datasource = match[i]
		case "depName":
			pin.depName = match[i]
		case "currentValue":
			pin.version = match[i]
		case "currentDigest":
			pin.digest = match[i]
		}
	}

	return pin
}

// Every "# renovate:" comment marks a pin; one no manager parses would go stale with
// no PR ever proposing a bump.
func TestRenovateReadsEveryPinACommentMarks(t *testing.T) {
	t.Parallel()

	workflows := workflowFiles(t)
	names := make([]string, 0, len(workflows)+1)
	names = append(names, "scripts/install-tools.sh")
	names = append(names, e2eGoFiles(t)...)

	for _, workflow := range workflows {
		rel, err := filepath.Rel(filepath.Join("..", ".."), workflow)
		if err != nil {
			t.Fatalf("relative path of %s: %v", workflow, err)
		}

		names = append(names, filepath.ToSlash(rel))
	}

	for _, name := range names {
		comments := len(renovateComment.FindAllString(readFile(t, filepath.Join("..", "..", name)), -1))
		if pins := commentPins(t, name); len(pins) != comments {
			t.Errorf("%s has %d renovate comments but Renovate reads %d pins: %+v", name, comments, len(pins), pins)
		}
	}
}

// e2eGoFiles lists the E2E module's Go files, where the harness pins the images it runs.
func e2eGoFiles(t *testing.T) []string {
	t.Helper()

	root := filepath.Join("..", "..")

	var names []string

	err := filepath.WalkDir(filepath.Join(root, "tests", "e2e"), func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if entry.Type().IsRegular() && strings.HasSuffix(name, ".go") {
			rel, relErr := filepath.Rel(root, name)
			if relErr != nil {
				return fmt.Errorf("relative path of %s: %w", name, relErr)
			}

			names = append(names, filepath.ToSlash(rel))
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk tests/e2e: %v", err)
	}

	return names
}

// The dev container installs golangci-lint through install-tools.sh, so it must be
// the release CI lints with: a local pass then means a CI pass.
func TestInstallToolsPinsCIsGolangciLint(t *testing.T) {
	t.Parallel()

	ci := ciLintVersion.FindStringSubmatch(readFile(t, filepath.Join("..", "..", ".github", "workflows", "ci-go.yaml")))
	if ci == nil {
		t.Fatal("ci-go.yaml sets no GOLANGCI_LINT_VERSION")
	}

	pins := commentPins(t, "scripts/install-tools.sh")

	i := slices.IndexFunc(pins, func(p renovatePin) bool { return p.depName == "golangci/golangci-lint" })
	if i < 0 {
		t.Fatal("Renovate reads no golangci-lint pin from scripts/install-tools.sh")
	}

	if pins[i].version != ci[1] {
		t.Errorf("install-tools.sh pins golangci-lint %s, CI %s", pins[i].version, ci[1])
	}

	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(pins[i].digest) {
		t.Errorf("install-tools.sh's golangci-lint digest %q is not a SHA-256", pins[i].digest)
	}
}

// A package-name regex alone matches across ecosystems: /k3s/, meant for an image,
// once froze testcontainers-go/modules/k3s while its siblings moved on.
func TestRenovateRulesThatStopUpdatesFreezeNoGoDependency(t *testing.T) {
	t.Parallel()

	deps := goDependencies(t)

	for _, rule := range readRenovateConfig(t).PackageRules {
		if rule.Enabled == nil || *rule.Enabled ||
			(len(rule.MatchDatasources) > 0 && !slices.Contains(rule.MatchDatasources, "go")) {
			continue
		}

		for _, name := range rule.MatchPackageNames {
			for _, dep := range deps {
				if renovateNameMatches(t, name, dep) {
					t.Errorf("the rule disabling %q stops updates to the Go module %s", name, dep)
				}
			}
		}
	}
}

// goDependencies lists every third-party module the workspace requires; the
// repository's own modules are pinned by set-version.sh, not Renovate.
func goDependencies(t *testing.T) []string {
	t.Helper()

	var deps []string

	for _, module := range goModules() {
		for _, match := range goRequire.FindAllStringSubmatch(readFile(t, filepath.Join("..", "..", module, "go.mod")), -1) {
			if !strings.HasPrefix(match[1], "github.com/g0lab/g0efilter") {
				deps = append(deps, match[1])
			}
		}
	}

	if len(deps) == 0 {
		t.Fatal("no Go requirements found; the pattern no longer matches")
	}

	return deps
}

// renovateNameMatches reads a matchPackageNames entry as Renovate does: /regex/,
// a glob, or an exact name.
func renovateNameMatches(t *testing.T, pattern, name string) bool {
	t.Helper()

	if strings.HasPrefix(pattern, "/") && strings.HasSuffix(pattern, "/") {
		return compileRenovatePattern(t, pattern).MatchString(name)
	}

	matched, err := path.Match(pattern, name)
	if err != nil {
		t.Fatalf("matchPackageNames entry %q: %v", pattern, err)
	}

	return matched
}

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

type renovateManager struct {
	DatasourceTemplate   string   `json:"datasourceTemplate"`
	DepNameTemplate      string   `json:"depNameTemplate"`
	ManagerFilePatterns  []string `json:"managerFilePatterns"`
	MatchStrings         []string `json:"matchStrings"`
	MatchStringsStrategy string   `json:"matchStringsStrategy"`
}

type renovateConfig struct {
	CustomManagers []renovateManager `json:"customManagers"`
	IgnorePaths    []string          `json:"ignorePaths"`
	PackageRules   []struct {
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

	scripts, err := filepath.Glob(filepath.Join("..", "..", "scripts", "*.sh"))
	if err != nil || len(scripts) == 0 {
		t.Fatalf("list scripts: %v, found %d", err, len(scripts))
	}

	names := e2eGoFiles(t)

	for _, file := range append(workflowFiles(t), scripts...) {
		rel, err := filepath.Rel(filepath.Join("..", ".."), file)
		if err != nil {
			t.Fatalf("relative path of %s: %v", file, err)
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

// renovateDep is one dependency as Renovate sees it, for evaluating its package rules.
type renovateDep struct {
	manager, datasource, name, file, depType, currentValue string
	// Empty for Renovate's pre-lookup pass, which decides whether it looks a dependency up at all.
	updateType string
}

func readRenovateRules(t *testing.T) []map[string]any {
	t.Helper()

	var config struct {
		PackageRules []map[string]any `json:"packageRules"`
	}

	err := json.Unmarshal([]byte(readFile(t, filepath.Join("..", "..", ".github", "renovate.json"))), &config)
	if err != nil {
		t.Fatalf("parse renovate.json: %v", err)
	}

	return config.PackageRules
}

// renovateMatcher reads one match key's entries for dep, or nil for a key the test does
// not model.
func renovateMatcher(t *testing.T, key string, dep renovateDep) func(entry string) bool {
	t.Helper()

	switch key {
	case "matchPackageNames":
		return func(pattern string) bool { return renovateNameMatches(t, pattern, dep.name) }
	case "matchFileNames":
		return func(pattern string) bool {
			if prefix, recursive := strings.CutSuffix(pattern, "**"); recursive {
				return strings.HasPrefix(dep.file, prefix)
			}

			matched, _ := path.Match(pattern, dep.file)

			return matched
		}
	case "matchManagers":
		return func(manager string) bool { return manager == dep.manager }
	case "matchDatasources":
		return func(datasource string) bool { return datasource == dep.datasource }
	case "matchDepTypes":
		return func(depType string) bool { return depType == dep.depType }
	case "matchCurrentValue":
		return func(pattern string) bool {
			return dep.currentValue != "" && renovateNameMatches(t, pattern, dep.currentValue)
		}
	case "matchUpdateTypes":
		return func(updateType string) bool { return updateType == dep.updateType }
	}

	return nil
}

// renovateMatches reports whether a rule's match keys all hold for dep. A match key the
// test does not model fails it, so a new kind of rule cannot be misjudged silently.
func renovateMatches(t *testing.T, rule map[string]any, dep renovateDep) bool {
	t.Helper()

	for key, value := range rule {
		if !strings.HasPrefix(key, "match") {
			continue
		}

		hit := renovateMatcher(t, key, dep)
		if hit == nil {
			t.Fatalf("the rule %v uses %s, which this test does not model", rule["description"], key)
		}

		if !slices.ContainsFunc(asList(value), func(v any) bool { return hit(fmt.Sprint(v)) }) {
			return false
		}
	}

	return true
}

// renovateSetting applies the rules in order, as Renovate does: the last match setting
// key wins, and nil means none sets it.
func renovateSetting(t *testing.T, rules []map[string]any, dep renovateDep, key string) any {
	t.Helper()

	var value any

	for _, rule := range rules {
		if v, set := rule[key]; set && renovateMatches(t, rule, dep) {
			value = v
		}
	}

	return value
}

func renovateEnabled(t *testing.T, rules []map[string]any, dep renovateDep) bool {
	t.Helper()

	on, set := renovateSetting(t, rules, dep, "enabled").(bool)

	return !set || on
}

// Renovate owns the g0efilter pins set-version.sh never rewrites: each workflow's action
// and the filter image beside it, which must move together, and the E2E baseline release.
func TestRenovateMovesTheG0efilterPinsSetVersionLeavesToIt(t *testing.T) {
	t.Parallel()

	rules := readRenovateRules(t)

	for _, tc := range []struct {
		dep  renovateDep
		want bool
	}{
		{renovateDep{
			manager: "github-actions", datasource: "github-tags", name: "g0lab/g0efilter",
			file: ".github/workflows/test.yaml", depType: "action",
		}, true},
		{renovateDep{
			manager: "custom.regex", datasource: "docker", name: "docker.io/g0lab/g0efilter",
			file: ".github/workflows/test.yaml",
		}, true},
		{renovateDep{
			manager: "custom.regex", datasource: "docker", name: "g0lab/g0efilter",
			file: "tests/e2e/internal/harness/config.go",
		}, true},
		{renovateDep{
			manager: "kustomize", datasource: "github-tags", name: "g0lab/g0efilter",
			file: "deploy/kustomize/sidecar/kustomization.yaml",
		}, false},
		{renovateDep{
			manager: "helm-values", datasource: "docker", name: "docker.io/g0lab/g0efilter",
			file: "deploy/helm/g0efilter/values.yaml",
		}, false},
	} {
		if got := renovateEnabled(t, rules, tc.dep); got != tc.want {
			t.Errorf("%s pin of %s in %s: enabled = %v, want %v", tc.dep.manager, tc.dep.name, tc.dep.file, got, tc.want)
		}
	}
}

// A k8s.io minor ahead of controller-runtime fails to compile, so they share a group apart
// from gomod, which would otherwise hold every other Go bump behind it.
func TestRenovateMovesK8sWithControllerRuntimeApartFromTheRestOfGomod(t *testing.T) {
	t.Parallel()

	rules := readRenovateRules(t)

	for _, tc := range []struct {
		name, depType, group string
	}{
		{"k8s.io/api", "require", "k8s.io and controller-runtime"},
		{"k8s.io/apiextensions-apiserver", "indirect", "k8s.io and controller-runtime"},
		{"sigs.k8s.io/controller-runtime", "require", "k8s.io and controller-runtime"},
		{"sigs.k8s.io/controller-runtime/tools/setup-envtest", "indirect", "k8s.io and controller-runtime"},
		{"sigs.k8s.io/controller-tools", "indirect", "k8s.io and controller-runtime"},
		{"k8s.io/klog/v2", "indirect", "gomod"},
		{"sigs.k8s.io/yaml", "require", "gomod"},
		{"golang.org/x/crypto", "require", "gomod"},
	} {
		for _, update := range []string{"minor", "patch"} {
			dep := renovateDep{
				manager: "gomod", datasource: "go", name: tc.name, file: "controller/go.mod",
				depType: tc.depType, currentValue: "v0.1.0", updateType: update,
			}
			if got := renovateSetting(t, rules, dep, "groupName"); got != tc.group {
				t.Errorf("a %s update of %s joins group %v, want %s", update, tc.name, got, tc.group)
			}
		}
	}
}

// Unpinned, setup-envtest takes the newest Kubernetes release, so the API server under test
// changed with no commit; pinned, it moves only with the client-go the controller builds on.
func TestEnvtestRunsAPinnedKubernetesThatMovesWithTheK8sGroup(t *testing.T) {
	t.Parallel()

	script := readFile(t, filepath.Join("..", "..", "scripts", "test-go.sh"))
	if calls, pinned := strings.Count(script, "setup-envtest use"),
		strings.Count(script, `setup-envtest use -p path "$ENVTEST_K8S_VERSION"`); calls == 0 || calls != pinned {
		t.Errorf("test-go.sh runs setup-envtest use %d times, %d with $ENVTEST_K8S_VERSION", calls, pinned)
	}

	pins := commentPins(t, "scripts/test-go.sh")

	i := slices.IndexFunc(pins, func(p renovatePin) bool { return p.depName == "kubernetes-sigs/controller-tools" })
	if i < 0 {
		t.Fatal("Renovate reads no envtest pin from scripts/test-go.sh")
	}

	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(pins[i].version) {
		t.Errorf("test-go.sh pins envtest %q, not an exact release", pins[i].version)
	}

	rules := readRenovateRules(t)

	for _, update := range []string{"minor", "patch"} {
		dep := renovateDep{
			manager: "custom.regex", datasource: pins[i].datasource, name: pins[i].depName,
			file: "scripts/test-go.sh", currentValue: pins[i].version, updateType: update,
		}
		if got := renovateSetting(t, rules, dep, "groupName"); got != "k8s.io and controller-runtime" {
			t.Errorf("a %s update of envtest joins group %v, want k8s.io and controller-runtime", update, got)
		}
	}
}

// An indirect pseudo-version moves only by commit, which can need a host the filter blocks, and an
// indirect major is a module path nothing imports; Renovate skips both and keeps tagged minors and patches.
func TestRenovateSkipsIndirectPseudoVersionsAndMajorsButNotTaggedUpdates(t *testing.T) {
	t.Parallel()

	rules := readRenovateRules(t)

	for _, tc := range []struct {
		depType, version, update string
		want                     bool
	}{
		{"indirect", "v0.0.0-20260626114624-be93311217bd", "", false},
		{"indirect", "v1.36.12-0.20260120151049-f2248ac996af", "", false},
		{"indirect", "v1.2.3-rc.1.0.20260120151049-f2248ac996af", "", false},
		{"indirect", "v2.0.0-20190809123943-df4f5c81cb3b+incompatible", "", false},
		{"indirect", "v1.36.12", "", true},
		{"indirect", "v1.2.3-rc.1", "", true},
		{"indirect", "v28.5.2+incompatible", "", true},
		{"indirect", "v3.0.5", "patch", true},
		{"indirect", "v3.0.5", "minor", true},
		{"indirect", "v3.0.5", "major", false},
		{"require", "v3.0.5", "major", true},
		{"require", "v0.0.0-20260626114624-be93311217bd", "", true},
	} {
		dep := renovateDep{
			manager: "gomod", datasource: "go", name: "example.com/mod", file: "tests/e2e/go.mod",
			depType: tc.depType, currentValue: tc.version, updateType: tc.update,
		}
		if got := renovateEnabled(t, rules, dep); got != tc.want {
			t.Errorf("%s requirement at %s, %q update: enabled = %v, want %v", tc.depType, tc.version, tc.update, got, tc.want)
		}
	}
}

// Renovate reads a tool version passed to an action itself. A comment would propose each bump
// twice, and pinning a digest the input cannot hold fails the branch on every run.
func TestRenovateReadsKubectlOnceAndPinsNoDigestForIt(t *testing.T) {
	t.Parallel()

	rules := readRenovateRules(t)

	for _, name := range []string{".github/workflows/ci-go.yaml", ".github/workflows/test.yaml"} {
		if !strings.Contains(readFile(t, filepath.Join("..", "..", name)), "uses: azure/setup-kubectl@") {
			t.Errorf("%s no longer sets up kubectl; drop it from this test", name)
		}

		for _, pin := range commentPins(t, name) {
			if pin.depName == "kubernetes/kubernetes" {
				t.Errorf("%s marks kubectl with a renovate comment as well", name)
			}
		}

		tool := renovateDep{
			manager: "github-actions", datasource: "github-releases", name: "kubernetes/kubernetes", file: name,
		}
		if got := renovateSetting(t, rules, tool, "pinDigests"); got != false {
			t.Errorf("kubectl in %s: pinDigests = %v, want false", name, got)
		}

		action := renovateDep{
			manager: "github-actions", datasource: "github-tags", name: "azure/setup-kubectl", file: name, depType: "action",
		}
		if got := renovateSetting(t, rules, action, "pinDigests"); got != nil {
			t.Errorf("the setup-kubectl action in %s: pinDigests = %v, want the top-level setting", name, got)
		}
	}
}

// ghcr.io gives no release times, so requiring one holds an update forever. Without it nothing
// enforces the soak, so none of these may merge unattended.
func TestRenovateOffersGhcrImageUpdatesToAPersonWithoutAReleaseTime(t *testing.T) {
	t.Parallel()

	rules := readRenovateRules(t)
	found := 0

	for _, file := range workflowFiles(t) {
		name := ".github/workflows/" + filepath.Base(file)

		for _, pin := range commentPins(t, name) {
			if !strings.HasPrefix(pin.depName, "ghcr.io/") {
				continue
			}

			found++

			for _, update := range []string{"minor", "patch"} {
				dep := renovateDep{
					manager: "custom.regex", datasource: pin.datasource, name: pin.depName, file: name,
					currentValue: pin.version, updateType: update,
				}
				if got := renovateSetting(t, rules, dep, "minimumReleaseAgeBehaviour"); got != "timestamp-optional" {
					t.Errorf("a %s update of %s: minimumReleaseAgeBehaviour = %v, want timestamp-optional", update, pin.depName, got)
				}

				if got := renovateSetting(t, rules, dep, "automerge"); got != false {
					t.Errorf("a %s update of %s: automerge = %v, want false", update, pin.depName, got)
				}
			}
		}
	}

	if found == 0 {
		t.Fatal("no workflow pins a ghcr.io image; the pattern no longer matches")
	}
}

package repo_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// runScript runs a repository script with only PATH, HOME and env set, so the caller's
// environment, credentials included, never reaches it.
func runScript(t *testing.T, env []string, script string, args ...string) (string, int) {
	t.Helper()

	return runScriptIn(t, "", env, script, args...)
}

// runScriptIn is runScript from dir, the test's own directory when empty.
func runScriptIn(t *testing.T, dir string, env []string, script string, args ...string) (string, int) {
	t.Helper()

	bash, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is required: %v", err)
	}

	path, err := filepath.Abs(filepath.Join("..", "..", script))
	if err != nil {
		t.Fatalf("locate %s: %v", script, err)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	//nolint:gosec // a repository script with test-chosen arguments
	cmd := exec.CommandContext(ctx, bash, append([]string{path}, args...)...)
	cmd.Env = append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir()}, env...)
	cmd.Dir = dir

	out, err := cmd.CombinedOutput()
	if exitErr, ok := errors.AsType[*exec.ExitError](err); ok {
		return string(out), exitErr.ExitCode()
	}

	if err != nil {
		t.Fatalf("run %s: %v", script, err)
	}

	return string(out), 0
}

func writeTemp(t *testing.T, name, content string) string {
	t.Helper()

	file := filepath.Join(t.TempDir(), name)

	err := os.WriteFile(file, []byte(content), 0o600)
	if err != nil {
		t.Fatalf("write %s: %v", file, err)
	}

	return file
}

// Each refusal comes before any download or go command, so these run offline.
func TestInstallToolsRefusesAnythingButAKnownTool(t *testing.T) {
	t.Parallel()

	for name, args := range map[string][]string{
		"no tool":                      nil,
		"an unknown tool":              {"helm", "nope"},
		"two names in one argument":    {"golangci-lint cosign"},
		"an option it does not define": {"-x"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, nil, "scripts/install-tools.sh", args...)
			if code != 1 || !strings.Contains(out, "::error::install-tools:") {
				t.Errorf("exit %d, output %q; want exit 1 with an ::error::", code, out)
			}
		})
	}
}

// Every refusal comes before the token request, so a bad input never spends the token.
func TestDockerHubDescriptionRefusesBadInputBeforeAnyRequest(t *testing.T) {
	t.Parallel()

	good := writeTemp(t, "good.md", "# made-up readme\n")
	creds := []string{"DOCKERHUB_USERNAME=example-user", "DOCKERHUB_TOKEN=made-up-token"}

	tests := []struct {
		name string
		env  []string
		args []string
		want string
	}{
		{"no repository", creds, []string{good}, "usage:"},
		{"no username", creds[1:], []string{good, "example/app"}, "DOCKERHUB_USERNAME is not set"},
		{"no token", creds[:1], []string{good, "example/app"}, "DOCKERHUB_TOKEN is not set"},
		{"an empty file", creds, []string{writeTemp(t, "empty.md", ""), "example/app"}, "missing or empty"},
		{
			"a file past Docker Hub's limit", creds,
			[]string{writeTemp(t, "big.md", strings.Repeat("a", 25001)), "example/app"},
			"at most 25000",
		},
		{"a path in the repository", creds, []string{good, "example/app/../other"}, "not a Docker Hub NAMESPACE/NAME"},
		{"an uppercase repository", creds, []string{good, "Example/app"}, "not a Docker Hub NAMESPACE/NAME"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, tc.env, ".github/scripts/dockerhub-description.sh", tc.args...)
			if code != 1 || !strings.Contains(out, tc.want) || strings.Contains(out, "made-up-token") {
				t.Errorf("exit %d, output %q; want exit 1 saying %q, without the token", code, out, tc.want)
			}
		})
	}
}

// Docker Hub resolves links against hub.docker.com, so every relative one must point
// back at the repository, while absolute ones stay as they are.
func TestDockerHubReadmeMakesRelativeLinksAbsolute(t *testing.T) {
	t.Parallel()

	in := strings.Join([]string{
		"[policy](docs/policy.md#grants)",
		"[root](/docs/a.md)",
		"[top](#install)",
		"![logo](img/logo.png)",
		"[site](https://example.com/x)",
		"[mail](mailto:someone@example.com)",
		"[cdn](//cdn.example.com/x)",
	}, "\n") + "\n"

	want := strings.Join([]string{
		"[policy](https://github.com/example/app/blob/main/docs/policy.md#grants)",
		"[root](https://github.com/example/app/blob/main/docs/a.md)",
		"[top](https://github.com/example/app/blob/main/README.md#install)",
		"![logo](https://github.com/example/app/raw/main/img/logo.png)",
		"[site](https://example.com/x)",
		"[mail](mailto:someone@example.com)",
		"[cdn](//cdn.example.com/x)",
	}, "\n") + "\n"

	out, code := runScript(t, nil, ".github/scripts/dockerhub-readme.sh",
		writeTemp(t, "README.md", in), "https://github.com/example/app/blob/main")
	if code != 0 || out != want {
		t.Errorf("exit %d, output:\n%s\nwant:\n%s", code, out, want)
	}
}

// The URL lands in a sed replacement, where # ends the expression and & repeats the match.
func TestDockerHubReadmeRefusesAURLSedWouldInterpret(t *testing.T) {
	t.Parallel()

	readme := writeTemp(t, "README.md", "[a](b)\n")

	for _, blob := range []string{
		"https://github.com/example/app/blob/main#x",
		"https://github.com/example/app/blob/a&b",
		"https://example.com/example/app/blob/main",
		"https://github.com/example/app/tree/main",
	} {
		out, code := runScript(t, nil, ".github/scripts/dockerhub-readme.sh", readme, blob)
		if code != 1 || !strings.Contains(out, "::error::dockerhub-readme:") {
			t.Errorf("%s: exit %d, output %q; want a refusal", blob, code, out)
		}
	}
}

// commitFiles commits new content for each file in dir and returns the commit's hash.
func commitFiles(t *testing.T, dir, message string, files ...string) string {
	t.Helper()

	for _, file := range files {
		path := filepath.Join(dir, file)

		err := os.MkdirAll(filepath.Dir(path), 0o750)
		if err == nil {
			err = os.WriteFile(path, []byte(message+"\n"), 0o600)
		}

		if err != nil {
			t.Fatalf("write %s: %v", file, err)
		}
	}

	gitIn(t, dir, "add", "-A")
	gitIn(t, dir, "commit", "-q", "--allow-empty", "-m", message)

	return gitIn(t, dir, "rev-parse", "HEAD")
}

// gitRepo makes a repository of made-up commits, one per file list, and returns its
// directory and each commit's hash.
func gitRepo(t *testing.T, commits ...[]string) (string, []string) {
	t.Helper()

	dir := t.TempDir()
	gitIn(t, dir, "init", "-q")

	hashes := make([]string, 0, len(commits))
	for i, files := range commits {
		hashes = append(hashes, commitFiles(t, dir, fmt.Sprintf("change %d", i), files...))
	}

	return dir, hashes
}

func TestE2ERelevanceJudgesAPullRequestByTheSuitesPaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		files []string
		want  string
	}{
		{"agent code", []string{"agent/filter/a.go"}, "true"},
		{"the workspace file", []string{"go.work"}, "true"},
		{"the workflow itself", []string{".github/workflows/test.yaml"}, "true"},
		{"the script that runs a shard", []string{".github/scripts/e2e-shard.sh"}, "true"},
		{"the script that judges the results", []string{".github/scripts/suite-result.sh"}, "true"},
		{"what the images leave out", []string{".dockerignore"}, "true"},
		{"a Kubernetes example", []string{"examples/kubernetes/pod.yaml"}, "true"},
		{"docs only", []string{"docs/a.md", "README.md"}, "false"},
		{"a lookalike directory", []string{"agentx/a.go", "examples/github/a.yaml"}, "false"},
		{"the workspace sum", []string{"go.work.sum"}, "false"},
		{"a release's version bump", []string{"VERSION"}, "true"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir, hashes := gitRepo(t, []string{"base.txt"}, tc.files)
			output := filepath.Join(t.TempDir(), "output")

			out, code := runScriptIn(t, dir, []string{"GITHUB_OUTPUT=" + output},
				".github/scripts/suite-relevant.sh", "e2e", "pull_request", hashes[0], hashes[1])

			written, err := os.ReadFile(output) //nolint:gosec // the test's own temp file
			if code != 0 || err != nil || string(written) != "relevant="+tc.want+"\n" {
				t.Errorf("exit %d, output %q, GITHUB_OUTPUT %q (%v); want relevant=%s", code, out, written, err, tc.want)
			}
		})
	}
}

func TestActionRelevanceJudgesAPullRequestByTheActionsPaths(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		files []string
		want  string
	}{
		{"the action's code", []string{"action/src/main.js"}, "true"},
		{"the action's metadata", []string{"action.yml"}, "true"},
		{"the agent it runs", []string{"agent/filter/a.go"}, "true"},
		{"the image it builds", []string{"tests/e2e/compose.build.yaml"}, "true"},
		{"what the image leaves out", []string{".dockerignore"}, "true"},
		{"the controller", []string{"controller/main.go"}, "false"},
		{"other e2e files", []string{"tests/e2e/k8s_test.go"}, "false"},
		{"docs only", []string{"docs/a.md"}, "false"},
		{"a release's version bump", []string{"VERSION"}, "true"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir, hashes := gitRepo(t, []string{"base.txt"}, tc.files)

			out, code := runScriptIn(t, dir, nil,
				".github/scripts/suite-relevant.sh", "action", "pull_request", hashes[0], hashes[1])
			if code != 0 || out != "relevant="+tc.want+"\n" {
				t.Errorf("exit %d, output %q; want relevant=%s", code, out, tc.want)
			}
		})
	}
}

// The base is main's head, so what main changed since the branch left it is not the branch's.
func TestSuiteRelevanceIgnoresWhatMainChangedAfterTheBranchLeftIt(t *testing.T) {
	t.Parallel()

	for file, want := range map[string]string{"docs/a.md": "false", "agent/b.go": "true"} {
		dir, hashes := gitRepo(t, []string{"base.txt"}, []string{"agent/a.go"})
		gitIn(t, dir, "checkout", "-q", hashes[0])
		head := commitFiles(t, dir, "the branch", file)

		out, code := runScriptIn(t, dir, nil,
			".github/scripts/suite-relevant.sh", "e2e", "pull_request", hashes[1], head)
		if code != 0 || out != "relevant="+want+"\n" {
			t.Errorf("%s: exit %d, output %q; want relevant=%s", file, code, out, want)
		}
	}
}

// A push to main, a schedule or a manual run carries no pull request, so its suites always run.
func TestSuiteRelevanceRunsTheSuitesForEveryOtherEvent(t *testing.T) {
	t.Parallel()

	for _, event := range []string{"push", "schedule", "workflow_dispatch"} {
		out, code := runScript(t, nil, ".github/scripts/suite-relevant.sh", "e2e", event, "", "")
		if code != 0 || out != "relevant=true\n" {
			t.Errorf("%s: exit %d, output %q; want relevant=true", event, code, out)
		}
	}
}

// A diff that fails must fail the job, never read as nothing relevant changed.
func TestSuiteRelevanceRefusesWhatItCannotJudge(t *testing.T) {
	t.Parallel()

	dir, hashes := gitRepo(t, []string{"base.txt"})
	missing := strings.Repeat("ab", 20)

	gitIn(t, dir, "checkout", "-q", "--orphan", "unrelated")
	unrelated := commitFiles(t, dir, "another history", "other.txt")

	for name, args := range map[string][]string{
		"no arguments":         nil,
		"no head":              {"e2e", "pull_request", hashes[0]},
		"an unknown suite":     {"unit", "pull_request", hashes[0], hashes[0]},
		"a branch name":        {"e2e", "pull_request", "main", hashes[0]},
		"an abbreviated hash":  {"e2e", "pull_request", hashes[0][:12], hashes[0]},
		"a commit not fetched": {"e2e", "pull_request", hashes[0], missing},
		"no shared history":    {"e2e", "pull_request", hashes[0], unrelated},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, code := runScriptIn(t, dir, nil, ".github/scripts/suite-relevant.sh", args...)
			if code != 1 || !strings.Contains(out, "::error::suite-relevant:") || strings.Contains(out, "relevant=") {
				t.Errorf("exit %d, output %q; want exit 1 with an ::error:: and no answer", code, out)
			}
		})
	}
}

func TestSuiteResultRequiresEverySuiteWhenTheChangeIsRelevant(t *testing.T) {
	t.Parallel()

	needs := func(relevant, changes, suites string) string {
		return fmt.Sprintf(`{"changes":{"result":%q,"outputs":{"relevant":%q}},`+
			`"build":{"result":%q,"outputs":{}},"e2e":{"result":%q,"outputs":{}},`+
			`"kubernetes":{"result":%q,"outputs":{}}}`, changes, relevant, suites, suites, suites)
	}

	canceled := strings.Replace(needs("true", "success", "success"),
		`"kubernetes":{"result":"success"`, `"kubernetes":{"result":"cancelled"`, 1) //nolint:misspell // GitHub's spelling

	tests := []struct {
		name  string
		needs string
		pass  bool
	}{
		{"relevant, every suite passed", needs("true", "success", "success"), true},
		{"irrelevant, every suite skipped", needs("false", "success", "skipped"), true},
		{"relevant, suites skipped", needs("true", "success", "skipped"), false},
		{"relevant, a suite failed", strings.Replace(needs("true", "success", "success"),
			`"e2e":{"result":"success"`, `"e2e":{"result":"failure"`, 1), false},
		{"relevant, a suite canceled", canceled, false},
		{"irrelevant, yet a suite ran", needs("false", "success", "success"), false},
		{"the relevance check failed", needs("", "failure", "skipped"), false},
		{"no relevance answer", needs("", "success", "skipped"), false},
		{"not JSON", "success,success", false},
		{"no changes job", `{"build":{"result":"success"}}`, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, nil, ".github/scripts/suite-result.sh", tc.needs)
			if tc.pass && code != 0 {
				t.Errorf("exit %d, output %q; want a pass", code, out)
			}

			if !tc.pass && (code != 1 || !strings.Contains(out, "::error::suite-result:")) {
				t.Errorf("exit %d, output %q; want exit 1 with an ::error::", code, out)
			}
		})
	}
}

// Each refusal comes before any download, so these run offline.
func TestChartIndexRefusesAnythingButAPlainTag(t *testing.T) {
	t.Parallel()

	repo := []string{"GITHUB_REPOSITORY=example/app"}

	for name, tc := range map[string]struct {
		env  []string
		args []string
	}{
		"no tag":            {repo, nil},
		"two tags":          {repo, []string{"v1.2.3", "v1.2.4"}},
		"a prerelease":      {repo, []string{"v1.2.3-rc.1"}},
		"a branch":          {repo, []string{"main"}},
		"no repository set": {nil, []string{"v1.2.3"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, tc.env, ".github/scripts/chart-index.sh", tc.args...)
			if code != 1 || !strings.Contains(out, "::error::chart-index:") {
				t.Errorf("exit %d, output %q; want exit 1 with an ::error::", code, out)
			}
		})
	}
}

// Each refusal comes before docker runs, so these run offline.
func TestImageAliasRefusesAnythingButARepositoryDigestAndTags(t *testing.T) {
	t.Parallel()

	digest := "sha256:" + strings.Repeat("0a", 32)

	for name, args := range map[string][]string{
		"no tag":                {"docker.io/example/app", digest},
		"no registry path":      {"docker.io", digest, "latest"},
		"an uppercase name":     {"docker.io/Example/app", digest, "latest"},
		"a tag in the repo":     {"docker.io/example/app:v1", digest, "latest"},
		"shell in the repo":     {"docker.io/example/app;true", digest, "latest"},
		"a short digest":        {"docker.io/example/app", "sha256:0a0a", "latest"},
		"another algorithm":     {"docker.io/example/app", "sha512:" + strings.Repeat("0a", 32), "latest"},
		"a tag with a slash":    {"docker.io/example/app", digest, "v1/x"},
		"a tag with a dash":     {"docker.io/example/app", digest, "-latest"},
		"a tag past 128 bytes":  {"docker.io/example/app", digest, strings.Repeat("a", 129)},
		"a good and a bad tag":  {"ghcr.io/example/app", digest, "v1", "bad tag"},
		"a digest with a space": {"ghcr.io/example/app", digest + " ", "v1"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, nil, "scripts/image-alias.sh", args...)
			if code != 1 || !strings.Contains(out, "::error::image-alias:") {
				t.Errorf("exit %d, output %q; want exit 1 with an ::error::", code, out)
			}
		})
	}
}

// fakeGH answers tested-release.sh's gh api calls from JSON keyed by commit: its
// checks' runs by name, the pull requests merged as it, and its tree.
func fakeGH(t *testing.T, checks, pulls, trees string) []string {
	t.Helper()

	jq, err := exec.LookPath("jq")
	if err != nil {
		t.Fatalf("jq is required: %v", err)
	}

	bin := t.TempDir()
	stub := `#!/usr/bin/env bash
for arg in "$@"; do
  case "$arg" in
    repos/*) path="$arg" ;;
    check_name=*) name="${arg#check_name=}" ;;
  esac
done
commit="$(basename "$(dirname "$path")")"
case "$path" in
  */check-runs) jq -c --arg c "$commit" --arg n "$name" '{check_runs: (.[$c][$n] // [])}' <<< "$GH_CHECKS" ;;
  */pulls) jq -c --arg c "$commit" '.[$c] // []' <<< "$GH_PULLS" ;;
  */git/commits/*) jq -ec --arg c "$(basename "$path")" '.[$c] | select(.) | {tree: {sha: .}}' <<< "$GH_TREES" ;;
  *) exit 1 ;;
esac
`

	err = os.WriteFile(filepath.Join(bin, "gh"), []byte(stub), 0o700) //nolint:gosec // an executable test stub
	if err != nil {
		t.Fatal(err)
	}

	return []string{
		"PATH=" + bin + ":" + filepath.Dir(jq) + ":/usr/bin:/bin",
		"GH_CHECKS=" + checks, "GH_PULLS=" + pulls, "GH_TREES=" + trees, "GITHUB_REPOSITORY=example/app",
	}
}

// checkRuns is every required check on commit, each with one run of conclusion by app,
// except E2E, which gets e2e: its runs as JSON.
func checkRuns(commit string, app int, conclusion, e2e string) string {
	run := func(name string) string {
		return fmt.Sprintf(`[{"name":%q,"status":"completed","conclusion":%q,"app":{"id":%d},`+
			`"started_at":"2026-01-01T00:00:00Z"}]`, name, conclusion, app)
	}

	if e2e == "" {
		e2e = run("E2E")
	}

	return fmt.Sprintf(`%q:{"Validate, test, lint":%s,"E2E":%s,"Action tests":%s}`,
		commit, run("Validate, test, lint"), e2e, run("Action tests"))
}

//nolint:funlen // one table of every route to a tagged tree, and every refusal
func TestTestedReleaseTagsOnlyATreeEveryRequiredCheckPassedOn(t *testing.T) {
	t.Parallel()

	main, head, other := strings.Repeat("aa", 20), strings.Repeat("bb", 20), strings.Repeat("cc", 20)
	merged := func(branch string) string {
		return fmt.Sprintf(`{%q:[{"merged_at":"2026-01-01T00:00:00Z","merge_commit_sha":%q,`+
			`"head":{"ref":%q,"sha":%q}}]}`, main, main, branch, head)
	}
	trees := func(mainTree, headTree string) string {
		return fmt.Sprintf(`{%q:%q,%q:%q}`, main, mainTree, head, headTree)
	}
	treeA, treeB := strings.Repeat("1", 40), strings.Repeat("2", 40)
	released := merged("chore/release-v1.2.3")
	passed := "{" + checkRuns(head, 15368, "success", "") + "}"
	inProgress := `[{"name":"E2E","status":"in_progress","conclusion":null,"app":{"id":15368},` +
		`"started_at":"2026-01-01T00:00:00Z"}]`
	rerunFailed := `[{"name":"E2E","status":"completed","conclusion":"success","app":{"id":15368},` +
		`"started_at":"2026-01-01T00:00:00Z"},{"name":"E2E","status":"completed","conclusion":"failure",` +
		`"app":{"id":15368},"started_at":"2026-01-02T00:00:00Z"}]`

	notRelease := "is not the merge of chore/release-v1.2.3"
	onHead := "on the release pull request's head"

	tests := []struct {
		name                 string
		checks, pulls, trees string
		want                 string // in the output; a refusal unless it starts "pass: "
	}{
		{
			"the release PR's head passed and main has its tree", passed, released, trees(treeA, treeA),
			"pass: is the tree every required check passed on",
		},
		{
			"main itself passed, run by hand", "{" + checkRuns(main, 15368, "success", "") + "}", "{}", "{}",
			"pass: every required check passed on " + main,
		},
		{"main changed after the release PR was checked", passed, released, trees(treeA, treeB), "main changed"},
		{"main's tree cannot be read", passed, released, fmt.Sprintf(`{%q:%q}`, head, treeA), "could not read commit"},
		{
			"a check failed on the release PR", "{" + checkRuns(head, 15368, "failure", "") + "}", released,
			trees(treeA, treeA), onHead + " " + head + `, "Validate, test, lint" is failure`,
		},
		{
			"a check skipped on the release PR", "{" + checkRuns(head, 15368, "skipped", "") + "}", released,
			trees(treeA, treeA), `"Validate, test, lint" is skipped`,
		},
		{
			"a check still running", "{" + checkRuns(head, 15368, "success", inProgress) + "}", released,
			trees(treeA, treeA), `"E2E" is in_progress`,
		},
		{
			"the latest rerun failed", "{" + checkRuns(head, 15368, "success", rerunFailed) + "}", released,
			trees(treeA, treeA), `"E2E" is failure`,
		},
		{
			"another app posted the checks", "{" + checkRuns(head, 999, "success", "") + "}", released,
			trees(treeA, treeA), `"Validate, test, lint" is missing`,
		},
		{"main's head is another pull request", passed, merged("renovate/gomod"), trees(treeA, treeA), notRelease},
		{"main's head is an earlier release", passed, merged("chore/release-v1.2.2"), trees(treeA, treeA), notRelease},
		{"main's head is no pull request", passed, fmt.Sprintf(`{%q:[]}`, other), trees(treeA, treeA), notRelease},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, fakeGH(t, tc.checks, tc.pulls, tc.trees),
				".github/scripts/tested-release.sh", main, "1.2.3")

			want, pass := strings.CutPrefix(tc.want, "pass: ")
			if pass && (code != 0 || !strings.Contains(out, want)) {
				t.Errorf("exit %d, output %q; want a pass saying %q", code, out, want)
			}

			if !pass && (code != 1 || !strings.Contains(out, "::error::tested-release:") || !strings.Contains(out, want)) {
				t.Errorf("exit %d, output %q; want exit 1 with an ::error:: saying %q", code, out, want)
			}
		})
	}
}

// Each refusal comes before any request, so these run offline.
func TestTestedReleaseRefusesWhatItCannotCheck(t *testing.T) {
	t.Parallel()

	env := []string{"GITHUB_REPOSITORY=example/app"}
	sha := strings.Repeat("ab", 20)

	for name, tc := range map[string]struct {
		env  []string
		args []string
	}{
		"no arguments":        {env, nil},
		"no version":          {env, []string{sha}},
		"a branch name":       {env, []string{"main", "1.2.3"}},
		"an abbreviated hash": {env, []string{"abcdef1", "1.2.3"}},
		"a tag for a version": {env, []string{sha, "v1.2.3"}},
		"a prerelease":        {env, []string{sha, "1.2.3-rc.1"}},
		"no repository":       {nil, []string{sha, "1.2.3"}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, tc.env, ".github/scripts/tested-release.sh", tc.args...)
			if code != 1 || !strings.Contains(out, "::error::tested-release:") {
				t.Errorf("exit %d, output %q; want exit 1 with an ::error::", code, out)
			}
		})
	}
}

// releaseGH answers major-tag-target.sh's one request with release, or fails when it is empty.
func releaseGH(t *testing.T, release string) []string {
	t.Helper()

	bin := t.TempDir()
	stub := "#!/usr/bin/env bash\n[ -n \"$GH_RELEASE\" ] || exit 1\nprintf '%s' \"$GH_RELEASE\"\n"

	err := os.WriteFile(filepath.Join(bin, "gh"), []byte(stub), 0o700) //nolint:gosec // an executable test stub
	if err != nil {
		t.Fatal(err)
	}

	return []string{
		"PATH=" + bin + ":" + os.Getenv("PATH"), "GH_RELEASE=" + release, "RETRY_DELAY=0",
		"GITHUB_REPOSITORY=example/app",
	}
}

func TestTheMajorTagMovesOnlyToAPublishedReleaseOfItsMajorOnMain(t *testing.T) {
	t.Parallel()

	dir, hashes := gitRepo(t, []string{"base.txt"})
	gitIn(t, dir, "update-ref", "refs/remotes/origin/main", hashes[0])
	gitIn(t, dir, "tag", "v1.2.3")
	gitIn(t, dir, "branch", "v1.2.4")
	commitFiles(t, dir, "never merged", "side.txt")
	gitIn(t, dir, "tag", "v1.9.0")

	release := func(tag string, draft, prerelease bool) string {
		return fmt.Sprintf(`{"tag_name":%q,"draft":%t,"prerelease":%t}`, tag, draft, prerelease)
	}
	published := release("v1.2.3", false, false)

	for name, tc := range map[string]struct {
		release string
		args    []string
		want    string // the refusal, empty for a pass
	}{
		"a published release on main": {published, []string{"v1", "v1.2.3"}, ""},
		"no arguments":                {published, nil, "usage:"},
		"a major that is no tag":      {published, []string{"main", "v1.2.3"}, "not a major tag"},
		"a full version as the major": {published, []string{"v1.2", "v1.2.3"}, "not a major tag"},
		"a branch as the target":      {published, []string{"v1", "main"}, "not a plain vX.Y.Z"},
		"a prerelease tag":            {published, []string{"v1", "v1.2.3-rc.1"}, "not a plain vX.Y.Z"},
		"another major":               {published, []string{"v2", "v1.2.3"}, "is not a v2 release"},
		"a branch named like a tag":   {published, []string{"v1", "v1.2.4"}, "there is no tag v1.2.4"},
		"a tag off main":              {published, []string{"v1", "v1.9.0"}, "is not on main"},
		"no release":                  {"", []string{"v1", "v1.2.3"}, "could not read a published release"},
		"a draft":                     {release("v1.2.3", true, false), []string{"v1", "v1.2.3"}, "not a published"},
		"marked as a prerelease":      {release("v1.2.3", false, true), []string{"v1", "v1.2.3"}, "not a published"},
		"an answer for another tag":   {release("v1.0.0", false, false), []string{"v1", "v1.2.3"}, "not a published"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, code := runScriptIn(t, dir, releaseGH(t, tc.release), ".github/scripts/major-tag-target.sh", tc.args...)

			if tc.want == "" && (code != 0 || out != "commit="+hashes[0]+"\n") {
				t.Errorf("exit %d, output %q; want commit=%s", code, out, hashes[0])
			}

			if tc.want != "" && (code != 1 || !strings.Contains(out, "::error::major-tag-target:") ||
				!strings.Contains(out, tc.want)) {
				t.Errorf("exit %d, output %q; want a refusal saying %q", code, out, tc.want)
			}
		})
	}
}

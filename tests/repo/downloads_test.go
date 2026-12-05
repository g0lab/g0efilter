package repo_test

import (
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// downloadIntoShell matches a fetched script handed straight to a shell, which
// runs whatever the server sends that day.
var downloadIntoShell = []*regexp.Regexp{ //nolint:gochecknoglobals // the pattern list is the test's data
	regexp.MustCompile(`\b(curl|wget)\b[^\n|;&]*\|\s*(sudo\s+)?(ba|z|da)?sh\b`),
	regexp.MustCompile(`\b(ba|z|da)?sh\b[^\n]*(<\(|\$\()\s*(curl|wget)\b`),
}

func TestDownloadIntoShellMatchesEveryForm(t *testing.T) {
	t.Parallel()

	for line, want := range map[string]bool{
		`curl -sSfL https://example.com/install.sh | sh -s -- -b "$GOBIN"`: true,
		`wget -qO- https://example.com/i.sh | sudo bash`:                   true,
		`bash <(curl -fsSL https://example.com/i.sh)`:                      true,
		`sh -c "$(curl -fsSL https://example.com/i.sh)"`:                   true,
		`curl -fsSL -o "$tmp/a.tar.gz" "$url" && sha256sum --check`:        false,
		`curl -fsSL "$url" | jq .`:                                         false,
		`awk '$2 == f' checksums.txt | sha256sum --check`:                  false,
	} {
		got := slices.ContainsFunc(downloadIntoShell, func(re *regexp.Regexp) bool { return re.MatchString(line) })
		if got != want {
			t.Errorf("%q: matched = %v, want %v", line, got, want)
		}
	}
}

// Code the repository runs must come pinned and checked, never from whatever a
// URL serves when it runs.
func TestNothingPipesADownloadIntoAShell(t *testing.T) {
	t.Parallel()

	forEachCodeFile(t, func(rel, content string) {
		for _, re := range downloadIntoShell {
			if loc := re.FindString(content); loc != "" {
				t.Errorf("%s pipes a download into a shell: %q", rel, loc)
			}
		}
	})
}

// forEachCodeFile calls check with each file runsCode keeps, continued lines joined
// so a pipe on the next line is still seen.
func forEachCodeFile(t *testing.T, check func(rel, content string)) {
	t.Helper()

	root := filepath.Join("..", "..")

	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}

		if entry.IsDir() {
			if slices.Contains([]string{".git", "node_modules"}, entry.Name()) {
				return filepath.SkipDir
			}

			return nil
		}

		if runsCode(path, entry) {
			rel, _ := filepath.Rel(root, path)
			check(rel, strings.ReplaceAll(readFile(t, path), "\\\n", " "))
		}

		return nil
	})
	if err != nil {
		t.Fatalf("walk the repository: %v", err)
	}
}

// runsCode keeps the walk to regular files the repository executes: scripts,
// image builds, workflows and the dev container.
func runsCode(path string, entry fs.DirEntry) bool {
	if !entry.Type().IsRegular() {
		return false
	}

	name := entry.Name()
	if strings.HasSuffix(name, ".sh") ||
		strings.HasPrefix(name, "Containerfile") || strings.HasPrefix(name, "Dockerfile") {
		return true
	}

	slashed := filepath.ToSlash(path)

	return strings.Contains(slashed, "/.devcontainer/") ||
		(strings.Contains(slashed, "/.github/") && (strings.HasSuffix(name, ".yaml") || strings.HasSuffix(name, ".yml")))
}

package repo_test

import (
	"regexp"
	"testing"
)

// grepQuietInPipe matches output piped into a grep that stops at its first match:
// under pipefail the writer's SIGPIPE fails the pipeline, so a match reads as none.
var grepQuietInPipe = regexp.MustCompile(
	`\|\s*grep\b[^\n|;&]*\s(-[A-Za-z]*q[A-Za-z]*|--quiet|--silent)\b`)

func TestGrepQuietInPipeMatchesEveryForm(t *testing.T) {
	t.Parallel()

	for line, want := range map[string]bool{
		`docker logs g0efilter 2>&1 | grep -qE "startup\.ready|policy\.applied"`: true,
		`printf '%s\n' "${tools[@]}" | grep -qxF -- "$tool"`:                     true,
		`git diff --name-only "$a" "$b" | grep -E -q '^agent/'`:                  true,
		`echo "$out" | grep --quiet ready`:                                       true,
		`docker logs g0efilter 2>&1 | grep -E "startup\.ready" > /dev/null`:      false,
		`grep -qxF -- "$tool" <<< "$list"`:                                       false,
		`if grep -q pattern file; then`:                                          false,
		`git log --oneline | grep -c fix`:                                        false,
	} {
		if got := grepQuietInPipe.MatchString(line); got != want {
			t.Errorf("%q: matched = %v, want %v", line, got, want)
		}
	}
}

// A grep that quits early can turn a match into a failed pipeline: read it all
// (`grep ... >/dev/null`) or grep a file or here-string instead.
func TestNothingPipesIntoAQuietGrep(t *testing.T) {
	t.Parallel()

	forEachCodeFile(t, func(rel, content string) {
		if loc := grepQuietInPipe.FindString(content); loc != "" {
			t.Errorf("%s pipes into a grep that stops at its first match: %q", rel, loc)
		}
	})
}

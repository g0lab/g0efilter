package repo_test

import (
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var minimumVersionPattern = regexp.MustCompile(
	`(?m)name: minimumVersion\s+expression: "\[(\d+), (\d+), (\d+)\]"`)

// lastReleaseWithoutFloor is the last release whose agent ignores ENFORCE_FLOOR.
var lastReleaseWithoutFloor = [3]int{0, 11, 2} //nolint:gochecknoglobals // the test's data

func compareTriples(a, b [3]int) int {
	return slices.Compare(a[:], b[:])
}

func parseTriple(t *testing.T, text string) [3]int {
	t.Helper()

	var version [3]int

	for i, part := range strings.SplitN(strings.TrimSpace(text), ".", 3) {
		n, err := strconv.Atoi(part)
		if err != nil {
			t.Fatalf("version %q: %v", text, err)
		}

		version[i] = n
	}

	return version
}

// The minimum must exclude every release that ignores the floor and never pass the next
// release, or a mandatory namespace would refuse the webhook's own default once released.
func TestTheMandatoryMinimumIsTheFirstReleaseThatEnforcesTheFloor(t *testing.T) {
	t.Parallel()

	current := parseTriple(t, readFile(t, filepath.Join("..", "..", "VERSION")))
	next := [3]int{current[0], current[1], current[2] + 1}

	for _, policy := range []string{
		filepath.Join("deploy", "mandatory", "admission-policy.yaml"),
		filepath.Join("deploy", "helm", "g0efilter-controller", "templates", "admissionpolicy.yaml"),
	} {
		match := minimumVersionPattern.FindStringSubmatch(readFile(t, filepath.Join("..", "..", policy)))
		if match == nil {
			t.Fatalf("%s declares no minimumVersion", policy)
		}

		minimum := parseTriple(t, strings.Join(match[1:], "."))

		if compareTriples(minimum, lastReleaseWithoutFloor) <= 0 {
			t.Errorf("%s admits v%v, which predates ENFORCE_FLOOR", policy, minimum)
		}

		if compareTriples(minimum, current) > 0 && minimum != next {
			t.Errorf("%s requires v%v, past VERSION %v and its next patch", policy, minimum, current)
		}
	}
}

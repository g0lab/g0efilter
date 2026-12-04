//nolint:testpackage // exercises unexported grant parsing alongside ReadFile
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func writePolicy(t *testing.T, contents string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "policy.yaml")

	err := os.WriteFile(path, []byte(contents), 0o600)
	if err != nil {
		t.Fatalf("write policy: %v", err)
	}

	return path
}

func TestGrantsAreReadAlongsidePlainAllowlistEntries(t *testing.T) {
	t.Parallel()

	pol, err := ReadFile(writePolicy(t, `allowlist:
  domains:
    - 'github.com'
grants:
  - entry: 'tcp/api.example.com:443'
    expires: '2026-12-01T17:00:00+11:00'
  - entry: 'lapsed.example.com'
    expires: '2020-01-01T00:00:00Z'
`))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}

	if len(pol.AllowDomains) != 1 || pol.AllowDomains[0] != "github.com" {
		t.Errorf("AllowDomains = %v, want only github.com: grants are not permanent entries", pol.AllowDomains)
	}

	if len(pol.Grants) != 2 {
		t.Fatalf("Grants = %+v, want both, lapsed included: the agent decides what is in force", pol.Grants)
	}

	got := pol.Grants[0]
	want := DomainRule{Pattern: "api.example.com", Proto: ProtoTCP, Port: 443}

	if got.Entry != "tcp/api.example.com:443" || got.Rule != want ||
		!got.Expires.Equal(time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)) {
		t.Errorf("grant = %+v, want %v until 06:00 UTC", got, want)
	}
}

func TestAGrantMustNameOneExactHostAndWhenItLapses(t *testing.T) {
	t.Parallel()

	cases := map[string]struct{ entry, expires, want string }{
		"a wildcard":                {"*.example.com", "2026-12-01T06:00:00Z", "not an exact name"},
		"a mid-name wildcard":       {"api.*.example.com", "2026-12-01T06:00:00Z", "not an exact name"},
		"a regex":                   {`/^api\.example\.com$/`, "2026-12-01T06:00:00Z", "not an exact name"},
		"a punycode label":          {"xn--80ak6aa92e.com", "2026-12-01T06:00:00Z", "IDN label"},
		"a Unicode name":            {"b\u00fccher.example", "2026-12-01T06:00:00Z", "non-ASCII"},
		"an IP address":             {"192.0.2.10", "2026-12-01T06:00:00Z", "IP literal"},
		"no expiry":                 {"api.example.com", "", "RFC 3339"},
		"an expiry with no offset":  {"api.example.com", "2026-12-01T06:00:00", "RFC 3339"},
		"an expiry that is no date": {"api.example.com", "tomorrow", "RFC 3339"},
		"no entry":                  {"", "2026-12-01T06:00:00Z", "empty"},
	}

	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, err := ReadFile(writePolicy(t, "allowlist:\n  domains: ['github.com']\ngrants:\n"+
				"  - entry: '"+tc.entry+"'\n    expires: '"+tc.expires+"'\n"))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("ReadFile error = %v, want one mentioning %q", err, tc.want)
			}
		})
	}
}

// The learner rewrites the file it appends to; a grant written beside the
// allowlist must survive that rewrite unchanged.
func TestAppendingADomainKeepsTheGrants(t *testing.T) {
	t.Parallel()

	path := writePolicy(t, `allowlist:
  domains: ['github.com']
grants:
  - entry: 'api.example.com'
    expires: '2026-12-01T06:00:00Z'
`)

	err := AppendDomain(path, "learned.example.com")
	if err != nil {
		t.Fatalf("AppendDomain: %v", err)
	}

	pol, err := ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile after append: %v", err)
	}

	if len(pol.Grants) != 1 || pol.Grants[0].Entry != "api.example.com" ||
		!pol.Grants[0].Expires.Equal(time.Date(2026, 12, 1, 6, 0, 0, 0, time.UTC)) {
		t.Errorf("Grants after append = %+v, want the original grant", pol.Grants)
	}
}

func writeGrants(t *testing.T, contents string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "grants.yaml")

	err := os.WriteFile(path, []byte(contents), 0o600)
	if err != nil {
		t.Fatalf("write grants: %v", err)
	}

	return path
}

func TestAGrantsFileIsReadWithTheHashOfItsBytes(t *testing.T) {
	t.Parallel()

	contents := "grants:\n  - entry: 'tcp/api.example.com:443'\n    expires: '2026-12-01T06:00:00Z'\n"

	grants, hash, err := ReadGrants(writeGrants(t, contents))
	if err != nil {
		t.Fatalf("ReadGrants: %v", err)
	}

	if len(grants) != 1 || grants[0].Rule != (DomainRule{Pattern: "api.example.com", Proto: ProtoTCP, Port: 443}) {
		t.Errorf("grants = %+v, want the one tcp/api.example.com:443 grant", grants)
	}

	sum := sha256.Sum256([]byte(contents))
	if hash != hex.EncodeToString(sum[:]) {
		t.Errorf("hash = %q, want the SHA-256 of the file's bytes", hash)
	}
}

func TestAMissingOrEmptyGrantsFileHoldsNoGrants(t *testing.T) {
	t.Parallel()

	grants, hash, err := ReadGrants(filepath.Join(t.TempDir(), "absent.yaml"))
	if err != nil || grants != nil || hash != "" {
		t.Errorf("missing file: grants=%v hash=%q err=%v, want none and no error", grants, hash, err)
	}

	for name, contents := range map[string]string{"empty": "", "no list": "grants: []\n"} {
		grants, hash, err := ReadGrants(writeGrants(t, contents))
		if err != nil || len(grants) != 0 || hash == "" {
			t.Errorf("%s file: grants=%v hash=%q err=%v, want none, a hash and no error", name, grants, hash, err)
		}
	}
}

// The grants file comes from a less trusted writer than the policy, so anything
// that is not a grant must fail loudly instead of being ignored or applied.
func TestAGrantsFileCannotCarryAnythingButGrants(t *testing.T) {
	t.Parallel()

	grant := "grants:\n  - entry: 'api.example.com'\n    expires: '2026-12-01T06:00:00Z'\n"

	cases := map[string]string{
		"an allowlist":       grant + "allowlist:\n  domains: ['evil.example']\n",
		"a runtime block":    grant + "runtime:\n  mode: dns\n",
		"an unknown field":   "grants:\n  - entry: 'api.example.com'\n    expires: '2026-12-01T06:00:00Z'\n    ports: [22]\n",
		"a second document":  grant + "---\nallowlist:\n  domains: ['evil.example']\n",
		"a wildcard grant":   "grants:\n  - entry: '*.example.com'\n    expires: '2026-12-01T06:00:00Z'\n",
		"no expiry":          "grants:\n  - entry: 'api.example.com'\n",
		"a list at the root": "- entry: 'api.example.com'\n",
	}

	for name, contents := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			grants, _, err := ReadGrants(writeGrants(t, contents))
			if err == nil {
				t.Errorf("ReadGrants accepted %s: %+v", name, grants)
			}
		})
	}
}

func TestAGrantsFileOverTheSizeLimitIsRejected(t *testing.T) {
	t.Parallel()

	contents := "grants: []\n# " + strings.Repeat("x", MaxGrantsFileSize) + "\n"

	_, _, err := ReadGrants(writeGrants(t, contents))
	if !errors.Is(err, errGrantsFileTooLarge) {
		t.Errorf("ReadGrants error = %v, want errGrantsFileTooLarge", err)
	}
}

func TestAGrantsPathThatIsNotARegularFileIsRejected(t *testing.T) {
	t.Parallel()

	_, _, err := ReadGrants(t.TempDir())
	if !errors.Is(err, errNotRegularFile) {
		t.Errorf("ReadGrants on a directory = %v, want errNotRegularFile", err)
	}
}

func TestParseGrantEntryAppliesTheAgentsRules(t *testing.T) {
	t.Parallel()

	rule, err := ParseGrantEntry(" tcp/api.example.com:443 ")
	if err != nil || rule != (DomainRule{Pattern: "api.example.com", Proto: ProtoTCP, Port: 443}) {
		t.Errorf("ParseGrantEntry = %+v, %v; want tcp/api.example.com:443", rule, err)
	}

	for _, entry := range []string{"*.example.com", "192.0.2.1", "xn--80ak6aa92e.com", ""} {
		_, err := ParseGrantEntry(entry)
		if err == nil {
			t.Errorf("ParseGrantEntry(%q) accepted an entry a grant may not name", entry)
		}
	}
}

func TestAFIFOInPlaceOfTheGrantsFileIsRefusedWithoutBlocking(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "grants.yaml")

	err := syscall.Mkfifo(path, 0o600)
	if err != nil {
		t.Fatalf("mkfifo: %v", err)
	}

	done := make(chan error, 2)

	go func() {
		_, _, readErr := ReadGrants(path)
		done <- readErr

		_, hashErr := HashGrantsFile(path)
		done <- hashErr
	}()

	for range 2 {
		select {
		case err := <-done:
			if !errors.Is(err, errNotRegularFile) {
				t.Errorf("reading a FIFO = %v, want errNotRegularFile", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("reading a FIFO in place of the grants file blocked")
		}
	}
}

func TestAGrantsFileMayOnlyHoldFewShortPortBoundGrants(t *testing.T) {
	t.Parallel()

	soon := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	grant := func(entry, expires string) string {
		return "  - entry: '" + entry + "'\n    expires: '" + expires + "'\n"
	}

	var many strings.Builder

	many.WriteString("grants:\n")

	for range MaxGrantsFileGrants + 1 {
		many.WriteString(grant("tcp/api.example.com:443", soon))
	}

	cases := map[string]string{
		"a bare host, which opens every port": "grants:\n" + grant("api.example.com", soon),
		"a grant for more than a day": "grants:\n" +
			grant("tcp/api.example.com:443", time.Now().Add(48*time.Hour).UTC().Format(time.RFC3339)),
		"more grants than the cap": many.String(),
	}

	for name, contents := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			path := filepath.Join(t.TempDir(), "grants.yaml")

			err := os.WriteFile(path, []byte(contents), 0o600)
			if err != nil {
				t.Fatal(err)
			}

			grants, _, err := ReadGrants(path)
			if !errors.Is(err, errGrantsFileGrant) || grants != nil {
				t.Errorf("ReadGrants = %d grants, %v; want errGrantsFileGrant and none", len(grants), err)
			}
		})
	}
}

// The domain parser drops one trailing dot, so "pastebin.com.." would reach the
// filter as pastebin.com while a never list compared it as "pastebin.com.".
func TestAGrantNamesExactlyOneHostAndNothingThatReadsAsAnAddress(t *testing.T) {
	t.Parallel()

	for _, entry := range []string{
		"pastebin.com.", "tcp/pastebin.com.:443", "1.2.3.0x4", "tcp/a.0xff:443", "a.123",
	} {
		rule, err := ParseGrantEntry(entry)
		if err == nil {
			t.Errorf("ParseGrantEntry(%q) = %+v, want an error", entry, rule)
		}
	}

	_, err := ParseGrantEntry("tcp/api.example.com:443")
	if err != nil {
		t.Errorf("a plain grant was refused: %v", err)
	}
}

func TestAGrantsFileValidUntilStopsEveryGrantByThenWithoutChangingItsExpiry(t *testing.T) {
	t.Parallel()

	contents := "grants:\n" +
		"  - entry: 'tcp/api.example.com:443'\n    expires: '2026-12-01T07:00:00Z'\n" +
		"  - entry: 'tcp/soon.example.com:443'\n    expires: '2026-12-01T06:01:00Z'\n" +
		"validUntil: '2026-12-01T06:05:00Z'\n"

	grants, _, err := ReadGrants(writeGrants(t, contents))
	if err != nil || len(grants) != 2 {
		t.Fatalf("ReadGrants = %+v, %v; want both grants", grants, err)
	}

	until := time.Date(2026, 12, 1, 6, 5, 0, 0, time.UTC)

	long, short := grants[0], grants[1]
	if !long.Expires.Equal(time.Date(2026, 12, 1, 7, 0, 0, 0, time.UTC)) || !long.Lapses().Equal(until) {
		t.Errorf("long grant expires %v, lapses %v; want its own expiry kept and a lapse at %v",
			long.Expires, long.Lapses(), until)
	}

	if !short.Lapses().Equal(short.Expires) {
		t.Errorf("short grant lapses %v, want its own earlier expiry %v", short.Lapses(), short.Expires)
	}

	if !long.LapsedEarly(until) || long.LapsedEarly(until.Add(-time.Second)) || short.LapsedEarly(until) {
		t.Error("LapsedEarly should hold only for a grant stopped by validUntil before its own expiry")
	}
}

func TestAGrantsFileWithoutValidUntilLeavesEachGrantItsOwnExpiry(t *testing.T) {
	t.Parallel()

	grants, _, err := ReadGrants(writeGrants(t,
		"grants:\n  - entry: 'tcp/api.example.com:443'\n    expires: '2026-12-01T07:00:00Z'\n"))
	if err != nil || len(grants) != 1 {
		t.Fatalf("ReadGrants = %+v, %v", grants, err)
	}

	if !grants[0].Until.IsZero() || !grants[0].Lapses().Equal(grants[0].Expires) {
		t.Errorf("grant = %+v, want no validUntil and a lapse at its own expiry", grants[0])
	}
}

func TestAGrantsFileWithAMalformedValidUntilIsRejected(t *testing.T) {
	t.Parallel()

	grants, _, err := ReadGrants(writeGrants(t,
		"grants:\n  - entry: 'tcp/api.example.com:443'\n    expires: '2026-12-01T07:00:00Z'\nvalidUntil: 'soon'\n"))
	if !errors.Is(err, errGrantsFileGrant) || grants != nil {
		t.Errorf("ReadGrants = %+v, %v; want errGrantsFileGrant and no grants", grants, err)
	}
}

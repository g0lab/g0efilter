package repo_test

import (
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"go.yaml.in/yaml/v4"
)

const (
	imageScan   = ".github/scripts/image-scan.sh"
	scanDigestA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	scanDigestB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	scanGrype   = "ghcr.io/example/grype:v1.0.0@sha256:1111111111111111111111111111111111111111111111111111111111111111"
	scanTrivy   = "ghcr.io/example/trivy:0.9.0@sha256:2222222222222222222222222222222222222222222222222222222222222222"
	scanRelease = `{"tag":"v1.2.3","images":[{"name":"g0efilter","ref":"ghcr.io/example/g0efilter@sha256:` +
		scanDigestA + `"},{"name":"g0efilter-controller","ref":"ghcr.io/example/g0efilter-controller@sha256:` +
		scanDigestB + `"}]}`
)

func scannerImages() []string {
	return []string{"GRYPE_IMAGE=" + scanGrype, "TRIVY_IMAGE=" + scanTrivy}
}

type scanFinding struct {
	ID        string   `json:"id"`
	Severity  string   `json:"severity"`
	Package   string   `json:"package"`
	Installed string   `json:"installed"`
	Fixed     []string `json:"fixed"`
}

type scanResult struct {
	Findings   []scanFinding `json:"findings"`
	Suppressed int           `json:"suppressed"`
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()

	out, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}

	return string(out)
}

func grypeMatch(id, severity, pkg, version string, fixes ...string) map[string]any {
	return map[string]any{
		"vulnerability": map[string]any{"id": id, "severity": severity, "fix": map[string]any{"versions": fixes}},
		"artifact":      map[string]any{"name": pkg, "version": version},
	}
}

// withCVE adds the CVE Grype lists among a GO- finding's related vulnerabilities.
func withCVE(match map[string]any, cve string) map[string]any {
	match["relatedVulnerabilities"] = []map[string]string{{"id": cve}}

	return match
}

func grypeResult(t *testing.T, ignored int, matches ...map[string]any) string {
	t.Helper()

	return mustJSON(t, map[string]any{"matches": matches, "ignoredMatches": make([]map[string]any, ignored)})
}

func trivyVuln(id, severity, pkg, version, fixed string) map[string]any {
	return map[string]any{
		"VulnerabilityID": id, "Severity": severity, "PkgName": pkg, "InstalledVersion": version, "FixedVersion": fixed,
	}
}

func trivyResult(t *testing.T, suppressed int, vulns ...map[string]any) string {
	t.Helper()

	return mustJSON(t, map[string]any{"Results": []map[string]any{{
		"Vulnerabilities": vulns, "ExperimentalModifiedFindings": make([]map[string]any, suppressed),
	}}})
}

func requireJQ(t *testing.T) string {
	t.Helper()

	jq, err := exec.LookPath("jq")
	if err != nil {
		t.Fatal("jq is required: .github/scripts/image-scan.sh runs it")
	}

	return jq
}

// scanJQ runs filter from image-scan.jq on input.
func scanJQ(t *testing.T, input, filter string, args ...string) string {
	t.Helper()

	args = append(append([]string{"-L", filepath.Join("..", "..", ".github", "scripts")}, args...),
		`include "image-scan"; `+filter)
	cmd := exec.CommandContext(t.Context(), requireJQ(t), args...) //nolint:gosec // jq with test-chosen arguments
	cmd.Stdin = strings.NewReader(input)

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("jq %s: %v", filter, err)
	}

	return string(out)
}

// scanSummary is the summary image-scan.sh builds from these files, keyed by file name.
func scanSummary(t *testing.T, files map[string]string) string {
	t.Helper()

	raw := map[string]json.RawMessage{"release.json": json.RawMessage(scanRelease)}
	for name, content := range files {
		raw[name] = json.RawMessage(content)
	}

	return scanJQ(t, mustJSON(t, raw), "summary(.; $date; $grype; $trivy)",
		"--arg", "date", "2026-01-02", "--arg", "grype", scanGrype, "--arg", "trivy", scanTrivy)
}

// scanEnv puts stubs first on PATH. docker, gh and git fail unless a test stubs them,
// so no test reaches a real one; sleep returns at once, so retries take no time.
func scanEnv(t *testing.T, stubs map[string]string, env ...string) []string {
	t.Helper()

	bin := t.TempDir()
	all := map[string]string{"docker": "exit 99", "gh": "exit 99", "git": "exit 99", "sleep": "exit 0"}
	maps.Copy(all, stubs)

	for name, body := range all {
		//nolint:gosec // an executable test stub
		err := os.WriteFile(filepath.Join(bin, name), []byte("#!/usr/bin/env bash\n"+body+"\n"), 0o700)
		if err != nil {
			t.Fatal(err)
		}
	}

	return append([]string{"PATH=" + bin + ":" + filepath.Dir(requireJQ(t)) + ":/usr/bin:/bin"}, env...)
}

func exists(path string) bool {
	_, err := os.Stat(path)

	return err == nil
}

func compactJSON(t *testing.T, path string) string {
	t.Helper()

	return strings.TrimSpace(scanJQ(t, readFile(t, path), ".", "-c"))
}

func writeScanFiles(t *testing.T, files map[string]string) string {
	t.Helper()

	dir := t.TempDir()
	for name, content := range files {
		err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

func TestImageScanKeepsOnlyFindingFieldsOfAKnownShape(t *testing.T) {
	t.Parallel()

	grype := grypeResult(t, 1,
		withCVE(grypeMatch("GO-2026-0001", "Negligible", "stdlib", "go1.27.4", "1.27.5"), "CVE-2026-0001"),
		grypeMatch("GHSA-aaaa|<b>", "Severe", "pkg`x", "1.0 | evil", "2.0\n| x", ""),
	)
	trivy := trivyResult(t, 2, trivyVuln("CVE-2026-0002", "HIGH", "golang.org/x/net", "v0.1.0", "0.2.0, 0.3.1"))

	tests := []struct {
		name, input, filter string
		want                scanResult
	}{
		{"grype", grype, "grype", scanResult{Suppressed: 1, Findings: []scanFinding{
			{"CVE-2026-0001", "low", "stdlib", "1.27.4", []string{"1.27.5"}},
			{"?", "unknown", "?", "?", []string{"?"}},
		}}},
		{"trivy", trivy, "trivy", scanResult{Suppressed: 2, Findings: []scanFinding{
			{"CVE-2026-0002", "high", "golang.org/x/net", "v0.1.0", []string{"0.2.0", "0.3.1"}},
		}}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			var got scanResult

			err := json.Unmarshal([]byte(scanJQ(t, tc.input, tc.filter)), &got)
			if err != nil {
				t.Fatal(err)
			}

			if got.Suppressed != tc.want.Suppressed || !slices.EqualFunc(got.Findings, tc.want.Findings,
				func(a, b scanFinding) bool {
					return a.ID == b.ID && a.Severity == b.Severity && a.Package == b.Package &&
						a.Installed == b.Installed && slices.Equal(a.Fixed, b.Fixed)
				}) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

type shieldsBadge struct {
	SchemaVersion int    `json:"schemaVersion"`
	Label         string `json:"label"`
	Message       string `json:"message"`
	Color         string `json:"color"`
}

func scanBadge(t *testing.T, image string, files map[string]string) shieldsBadge {
	t.Helper()

	var badge shieldsBadge

	err := json.Unmarshal([]byte(scanJQ(t, scanSummary(t, files), "badge($name)", "--arg", "name", image)), &badge)
	if err != nil {
		t.Fatal(err)
	}

	return badge
}

func TestImageScanBadgeCountsEachVulnerabilityOnceAtItsHighestSeverity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, image, grype, trivy string
		label, message, color     string
	}{
		{"a clean image", "g0efilter", grypeResult(t, 3), trivyResult(t, 3), "agent vulns", "none", "brightgreen"},
		{
			"one vulnerability the scanners name and rate differently", "g0efilter",
			grypeResult(t, 0, withCVE(grypeMatch("GO-2026-0001", "Critical", "stdlib", "go1.27.4"), "CVE-2026-0001")),
			trivyResult(t, 0, trivyVuln("CVE-2026-0001", "HIGH", "stdlib", "v1.27.4", "")),
			"agent vulns", "1 critical", "red",
		},
		{
			"findings each scanner alone reports", "g0efilter",
			grypeResult(t, 0, grypeMatch("CVE-2026-0002", "High", "a", "1"), grypeMatch("CVE-2026-0003", "Low", "b", "1")),
			trivyResult(t, 0, trivyVuln("CVE-2026-0004", "MEDIUM", "c", "1", "")),
			"agent vulns", "1 high, 1 medium, 1 low", "orange",
		},
		{
			"only a medium", "g0efilter-controller", grypeResult(t, 0, grypeMatch("CVE-2026-0005", "Medium", "a", "1")),
			trivyResult(t, 0), "controller vulns", "1 medium", "yellow",
		},
		{
			"only a severity no scanner knows", "g0efilter-controller",
			grypeResult(t, 0, grypeMatch("CVE-2026-0006", "", "a", "1")), trivyResult(t, 0),
			"controller vulns", "1 unknown", "yellowgreen",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			badge := scanBadge(t, tc.image,
				map[string]string{"grype-" + tc.image + ".json": tc.grype, "trivy-" + tc.image + ".json": tc.trivy})
			if badge.SchemaVersion != 1 || badge.Label != tc.label || badge.Message != tc.message || badge.Color != tc.color {
				t.Errorf("badge = %+v, want label %q, message %q, color %q", badge, tc.label, tc.message, tc.color)
			}
		})
	}
}

func TestImageScanReportListsEveryFindingWithTheScannersThatFoundIt(t *testing.T) {
	t.Parallel()

	report := scanJQ(t, scanSummary(t, map[string]string{
		"grype-g0efilter.json": grypeResult(t, 2,
			grypeMatch("CVE-2026-0001", "Critical", "stdlib", "go1.27.4", "1.27.5"),
			grypeMatch("<script>alert(1)</script>", "High", "{% include x %}", "1|2"),
		),
		"trivy-g0efilter.json": trivyResult(t, 1,
			trivyVuln("CVE-2026-0001", "HIGH", "stdlib", "v1.27.4", "1.27.5")),
		"grype-g0efilter-controller.json": grypeResult(t, 0),
		"trivy-g0efilter-controller.json": trivyResult(t, 0),
	}), "report($repo)", "-r", "--arg", "repo", "example/app")

	for _, want := range []string{
		"g0efilter v1.2.3, scanned 2026-01-02 for linux/amd64 by Grype v1.0.0 and Trivy 0.9.0",
		"https://github.com/example/app/actions/workflows/image-scan.yaml",
		"`ghcr.io/example/g0efilter@sha256:" + scanDigestA + "`",
		"| Grype v1.0.0 | 1 | 1 | 0 | 0 | 0 | 2 |",
		"| Trivy 0.9.0 | 0 | 1 | 0 | 0 | 0 | 1 |",
		"| critical | `CVE-2026-0001` | `stdlib` | `1.27.4` | `1.27.5` | Grype, Trivy |",
		"| high | `?` | `?` | `?` |  | Grype |",
		"## g0efilter-controller",
		"No known vulnerabilities.",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}

	for _, unsafe := range []string{"<script>", "{%", "1|2"} {
		if strings.Contains(report, unsafe) {
			t.Errorf("report carries scanner text %q verbatim", unsafe)
		}
	}
}

func TestImageScanAlertFailsOnlyOnACriticalVulnerability(t *testing.T) {
	t.Parallel()

	critical := grypeResult(t, 0, grypeMatch("CVE-2026-0001", "Critical", "stdlib", "go1.27.4"))
	high := grypeResult(t, 0, grypeMatch("CVE-2026-0002", "High", "stdlib", "go1.27.4"))

	tests := []struct {
		name  string
		files map[string]string
		code  int
		want  []string
	}{
		{"a critical finding", map[string]string{
			"grype-g0efilter.json": critical, "trivy-g0efilter.json": trivyResult(t, 0),
			"grype-g0efilter-controller.json": grypeResult(t, 0), "trivy-g0efilter-controller.json": trivyResult(t, 0),
		}, 1, []string{"::error::image-scan: critical: g0efilter: CVE-2026-0001 in stdlib 1.27.4, found by Grype"}},
		{"nothing worse than high", map[string]string{
			"grype-g0efilter.json": high, "trivy-g0efilter.json": trivyResult(t, 0),
			"grype-g0efilter-controller.json": grypeResult(t, 0), "trivy-g0efilter-controller.json": trivyResult(t, 0),
		}, 0, []string{"no critical vulnerabilities"}},
		{"a critical finding while a scan is missing", map[string]string{
			"grype-g0efilter.json": grypeResult(t, 0), "trivy-g0efilter.json": trivyResult(t, 0),
			"grype-g0efilter-controller.json": critical,
		}, 1, []string{
			"::warning::image-scan: no results for trivy-g0efilter-controller",
			"::error::image-scan: critical: g0efilter-controller: CVE-2026-0001",
		}},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tc.files["release.json"] = scanRelease

			out, code := runScript(t, scanEnv(t, nil), imageScan, "alert", writeScanFiles(t, tc.files))
			if code != tc.code {
				t.Errorf("exit %d, want %d: %s", code, tc.code, out)
			}

			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q: %s", want, out)
				}
			}
		})
	}
}

func TestImageScanPublishesNothingWhileAScanIsMissing(t *testing.T) {
	t.Parallel()

	marker := filepath.Join(t.TempDir(), "called")
	called := "touch " + marker + "; exit 99"
	dir := writeScanFiles(t, map[string]string{
		"release.json": scanRelease, "grype-g0efilter.json": grypeResult(t, 0), "trivy-g0efilter.json": trivyResult(t, 0),
		"grype-g0efilter-controller.json": grypeResult(t, 0),
	})

	out, code := runScript(t, scanEnv(t, map[string]string{"git": called, "gh": called},
		append(scannerImages(), "GITHUB_REPOSITORY=example/app")...), imageScan, "publish", dir)
	if code != 0 || !strings.Contains(out, "::warning::image-scan: no results for trivy-g0efilter-controller") {
		t.Errorf("exit %d, output %q; want a warning naming the missing scan", code, out)
	}

	if exists(marker) {
		t.Error("publish ran git or gh with a scan missing")
	}
}

// Each refusal comes before docker runs, so these run offline.
func TestImageScanRefusesWhatItCannotScan(t *testing.T) {
	t.Parallel()

	release := func(name, ref string) string {
		return `{"tag":"v1.2.3","images":[{"name":"` + name + `","ref":"` + ref + `"}]}`
	}
	vex := `{"statements":[]}`
	digestRef := "ghcr.io/example/g0efilter@sha256:" + scanDigestA

	tests := []struct {
		name    string
		scanner string
		env     []string
		files   map[string]string
	}{
		{"an unknown scanner", "clair", scannerImages(), map[string]string{"release.json": scanRelease}},
		{
			"a scanner image pinned by tag alone", "grype",
			[]string{"GRYPE_IMAGE=ghcr.io/example/grype:v1.0.0"},
			map[string]string{"release.json": scanRelease},
		},
		{"no release", "grype", scannerImages(), map[string]string{}},
		{
			"an image the release does not publish", "grype", scannerImages(),
			map[string]string{"release.json": release("other", "ghcr.io/example/other@sha256:"+scanDigestA)},
		},
		{
			"an image by tag", "grype", scannerImages(), map[string]string{
				"release.json":           release("g0efilter", "ghcr.io/example/g0efilter:v1.2.3"),
				"g0efilter.openvex.json": vex,
			},
		},
		{
			"another image's digest", "grype", scannerImages(), map[string]string{
				"release.json":           release("g0efilter", "ghcr.io/example/g0efilter-controller@sha256:"+scanDigestA),
				"g0efilter.openvex.json": vex,
			},
		},
		{
			"an image without its VEX document", "trivy", scannerImages(),
			map[string]string{"release.json": release("g0efilter", digestRef)},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			marker := filepath.Join(t.TempDir(), "docker")

			out, code := runScript(t, scanEnv(t, map[string]string{"docker": "touch " + marker}, tc.env...),
				imageScan, "scan", tc.scanner, writeScanFiles(t, tc.files), t.TempDir())
			if code != 1 || !strings.Contains(out, "::error::image-scan:") {
				t.Errorf("exit %d, output %q; want exit 1 with an ::error::", code, out)
			}

			if exists(marker) {
				t.Error("docker ran before the refusal")
			}
		})
	}
}

func checkConfined(t *testing.T, call, image, digest string) {
	t.Helper()

	for _, want := range []string{
		"run --rm --read-only --cap-drop ALL --security-opt no-new-privileges", " --user ",
		":/vex.json:ro ", " " + image + " ", "@sha256:" + digest, "--vex /vex.json",
	} {
		if !strings.Contains(call, want) {
			t.Errorf("docker %q lacks %q", call, want)
		}
	}

	if strings.Contains(call, "docker.sock") || strings.Contains(call, "--privileged") {
		t.Errorf("docker %q hands the scanner the host", call)
	}
}

// SECURITY: a scanner is third-party code run on every scan, so it gets no capability,
// no writable root, no privilege escalation and no Docker socket.
func TestImageScanRunsEachScannerConfinedWithTheImagesVEX(t *testing.T) {
	t.Parallel()

	for _, scanner := range []string{"grype", "trivy"} {
		t.Run(scanner, func(t *testing.T) {
			t.Parallel()

			calls := filepath.Join(t.TempDir(), "calls")
			dir := writeScanFiles(t, map[string]string{
				"release.json": scanRelease, "g0efilter.openvex.json": "{}", "g0efilter-controller.openvex.json": "{}",
			})
			out := t.TempDir()
			docker := `printf '%s\n' "$*" >> ` + calls + `; echo '{"matches":[]}'`

			log, code := runScript(t, scanEnv(t, map[string]string{"docker": docker}, scannerImages()...),
				imageScan, "scan", scanner, dir, out)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, log)
			}

			lines := strings.Split(strings.TrimSpace(readFile(t, calls)), "\n")
			if len(lines) != 2 {
				t.Fatalf("docker ran %d times, want once per image: %q", len(lines), lines)
			}

			image := map[string]string{"grype": scanGrype, "trivy": scanTrivy}[scanner]
			checkConfined(t, lines[0], image, scanDigestA)
			checkConfined(t, lines[1], image, scanDigestB)

			for _, name := range []string{"g0efilter", "g0efilter-controller"} {
				if !exists(filepath.Join(out, scanner+"-"+name+".json")) {
					t.Errorf("no result for %s", name)
				}
			}
		})
	}
}

func TestImageScanWarnsAndKeepsNoResultWhenAScanCannotFinish(t *testing.T) {
	t.Parallel()

	for name, docker := range map[string]string{
		"the scanner fails":          `echo "net/http: TLS handshake timeout" >&2; exit 1`,
		"the scanner writes no JSON": `echo "not json"`,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			calls := filepath.Join(t.TempDir(), "calls")
			dir := writeScanFiles(t, map[string]string{
				"release.json": scanRelease, "g0efilter.openvex.json": "{}", "g0efilter-controller.openvex.json": "{}",
			})
			out := t.TempDir()

			log, code := runScript(t, scanEnv(t, map[string]string{"docker": "echo x >> " + calls + "; " + docker},
				scannerImages()...), imageScan, "scan", "trivy", dir, out)
			if code != 0 || strings.Count(log, "::warning::image-scan: trivy could not scan") != 2 {
				t.Errorf("exit %d, output %q; want exit 0 with a warning per image", code, log)
			}

			if got := strings.Count(readFile(t, calls), "x"); got != 6 {
				t.Errorf("docker ran %d times, want three tries per image", got)
			}

			entries, err := os.ReadDir(out)
			if err != nil || len(entries) != 0 {
				t.Errorf("results kept after a failed scan: %v %v", entries, err)
			}
		})
	}
}

// checkRelease checks what a release run wrote to dir and asked gh.
func checkRelease(t *testing.T, dir, calls, vex string) {
	t.Helper()

	wantRelease := `{"tag":"v1.2.3","images":[` +
		`{"name":"g0efilter","ref":"ghcr.io/example/g0efilter@sha256:` + scanDigestA + `"},` +
		`{"name":"g0efilter-controller","ref":"ghcr.io/example/g0efilter-controller@sha256:` + scanDigestB + `"}]}`
	if got := compactJSON(t, filepath.Join(dir, "release.json")); got != wantRelease {
		t.Errorf("release.json = %s, want %s", got, wantRelease)
	}

	for _, name := range []string{"g0efilter", "g0efilter-controller"} {
		if got := compactJSON(t, filepath.Join(dir, name+".openvex.json")); got != vex {
			t.Errorf("%s.openvex.json = %s, want %s", name, got, vex)
		}
	}

	for _, want := range []string{
		"attestation verify oci://ghcr.io/example/g0efilter:v1.2.3 --repo Example/app",
		"--signer-workflow Example/app/.github/workflows/release-build.yaml",
		"--predicate-type https://openvex.dev/ns/v0.2.0",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("gh calls lack %q:\n%s", want, calls)
		}
	}
}

func TestImageScanReleaseVerifiesEachImagesVEXAttestation(t *testing.T) {
	t.Parallel()

	// The stub answers attestation verify for the image named in its oci:// argument.
	gh := `printf '%s\n' "$*" >> "$GH_LOG"
case "$1 $2" in
  "release view") echo "$GH_TAG" ;;
  "attestation verify")
    [ -z "${GH_FAIL:-}" ] || exit 1
    for arg; do case "$arg" in oci://*) name="${arg##*/}"; name="${name%%:*}" ;; esac; done
    digest="$(jq -r --arg n "$name" '.[$n]' <<< "$GH_DIGESTS")"
    jq -n --arg d "$digest" --arg extra "${GH_EXTRA:-}" --argjson predicate "$GH_PREDICATE" '
      [{verificationResult: {statement: {subject: [{digest: {sha256: $d}}], predicate: $predicate}}}]
      + if $extra == "" then []
        else [{verificationResult: {statement: {subject: [{digest: {sha256: $extra}}]}}}] end' ;;
  *) exit 1 ;;
esac`
	digests := mustJSON(t, map[string]string{"g0efilter": scanDigestA, "g0efilter-controller": scanDigestB})
	vex := `{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}`

	tests := []struct {
		name string
		env  []string
		want string // in the output; a refusal unless it starts "pass: "
	}{
		{"every image's attestation verifies", nil, "pass: release v1.2.3"},
		{"a pre-release", []string{"GH_TAG=v1.2.3-rc.1"}, "is not a plain vX.Y.Z tag"},
		{"an attestation that does not verify", []string{"GH_FAIL=1"}, "could not verify the OpenVEX attestation"},
		{"attestations naming two digests", []string{"GH_EXTRA=" + scanDigestB}, "name no single digest"},
		{"an attestation holding no OpenVEX document", []string{"GH_PREDICATE={}"}, "holds no OpenVEX document"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ghLog := filepath.Join(t.TempDir(), "gh")
			dir := filepath.Join(t.TempDir(), "release")

			env := append([]string{
				"GITHUB_REPOSITORY=Example/app", "GH_LOG=" + ghLog, "GH_TAG=v1.2.3", "GH_DIGESTS=" + digests,
				"GH_PREDICATE=" + vex,
			}, tc.env...)

			out, code := runScript(t, scanEnv(t, map[string]string{"gh": gh}, env...), imageScan, "release", dir)

			want, pass := strings.CutPrefix(tc.want, "pass: ")
			if !pass {
				if code != 1 || !strings.Contains(out, "::error::image-scan:") || !strings.Contains(out, want) {
					t.Errorf("exit %d, output %q; want exit 1 with an ::error:: saying %q", code, out, want)
				}

				return
			}

			if code != 0 || !strings.Contains(out, want) {
				t.Fatalf("exit %d, output %q; want a pass saying %q", code, out, want)
			}

			checkRelease(t, dir, readFile(t, ghLog), vex)
		})
	}
}

var scanImagesList = regexp.MustCompile(`(?m)^IMAGES=\(([^)]*)\)`)

func TestImageScanCoversEveryImageAReleasePublishes(t *testing.T) {
	t.Parallel()

	match := scanImagesList.FindStringSubmatch(readFile(t, filepath.Join("..", "..", imageScan)))
	if match == nil {
		t.Fatal("image-scan.sh has no IMAGES=(...) list")
	}

	var workflow struct {
		Jobs map[string]struct {
			Strategy struct {
				Matrix struct {
					Include []struct {
						Image string `yaml:"image"`
					} `yaml:"include"`
				} `yaml:"matrix"`
			} `yaml:"strategy"`
		} `yaml:"jobs"`
	}

	release := readFile(t, filepath.Join("..", "..", ".github", "workflows", "release-build.yaml"))

	err := yaml.Unmarshal([]byte(release), &workflow)
	if err != nil {
		t.Fatal(err)
	}

	var released []string

	for _, job := range workflow.Jobs {
		for _, entry := range job.Strategy.Matrix.Include {
			if entry.Image != "" && !slices.Contains(released, entry.Image) {
				released = append(released, entry.Image)
			}
		}
	}

	scanned := strings.Fields(match[1])
	slices.Sort(scanned)
	slices.Sort(released)

	if len(released) == 0 || !slices.Equal(scanned, released) {
		t.Errorf("image-scan.sh scans %v; release-build.yaml publishes %v", scanned, released)
	}
}

package repo_test

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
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

// scanPlatforms are the architectures image-scan.sh scans, as its PLATFORMS lists them.
func scanPlatforms() []string {
	return []string{"amd64", "arm64"}
}

func scanRef(image string) string {
	return map[string]string{
		"g0efilter":            "ghcr.io/example/g0efilter@sha256:" + scanDigestA,
		"g0efilter-controller": "ghcr.io/example/g0efilter-controller@sha256:" + scanDigestB,
	}[image]
}

// stamped gives a scanner's result the identity that scanner writes for ref on arch, as
// the real output under testdata/image-scan carries it.
func stamped(t *testing.T, scanner, doc, ref, arch string) string {
	t.Helper()

	var result map[string]any

	err := json.Unmarshal([]byte(doc), &result)
	if err != nil {
		t.Fatal(err)
	}

	switch scanner {
	case "grype":
		result["descriptor"] = map[string]any{"name": "grype", "version": "1.0.0"}
		result["source"] = map[string]any{
			"type": "image", "target": map[string]any{"userInput": ref, "architecture": arch, "os": "linux"},
		}
	case "trivy":
		result["SchemaVersion"] = 2
		result["ArtifactType"] = "container_image"
		result["ArtifactName"] = ref
		result["Metadata"] = map[string]any{"ImageConfig": map[string]any{"architecture": arch, "os": "linux"}}
	default:
		t.Fatalf("unknown scanner %q", scanner)
	}

	return mustJSON(t, result)
}

// scanFiles names and stamps results as image-scan.sh writes them: SCANNER-IMAGE on every
// platform, SCANNER-IMAGE-ARCH on one; a key ending .json is written as it is.
func scanFiles(t *testing.T, files map[string]string) map[string]string {
	t.Helper()

	out := map[string]string{}

	for key, doc := range files {
		if strings.HasSuffix(key, ".json") {
			out[key] = doc

			continue
		}

		scanner, image, _ := strings.Cut(key, "-")
		platforms := scanPlatforms()

		for _, arch := range scanPlatforms() {
			if trimmed, ok := strings.CutSuffix(image, "-"+arch); ok {
				image, platforms = trimmed, []string{arch}
			}
		}

		for _, arch := range platforms {
			out[scanner+"-"+image+"-"+arch+".json"] = stamped(t, scanner, doc, scanRef(image), arch)
		}
	}

	return out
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

	// Grype writes an empty list, never null, when it finds nothing.
	return mustJSON(t, map[string]any{
		"matches": append([]map[string]any{}, matches...), "ignoredMatches": make([]map[string]any, ignored),
	})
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

// scanSummary is the summary image-scan.sh builds from these files, named as scanFiles
// takes them.
func scanSummary(t *testing.T, files map[string]string) string {
	t.Helper()

	raw := map[string]json.RawMessage{"release.json": json.RawMessage(scanRelease)}
	for name, content := range scanFiles(t, files) {
		raw[name] = json.RawMessage(content)
	}

	return scanJQ(t, mustJSON(t, raw), "summary(.; $date; $grype; $trivy; $platforms)",
		"--arg", "date", "2026-01-02", "--arg", "grype", scanGrype, "--arg", "trivy", scanTrivy,
		"--argjson", "platforms", `["linux/amd64","linux/arm64"]`)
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

var badgeDate = regexp.MustCompile(` \(\d{4}-\d{2}-\d{2}\)$`)

// badgeMessage is a badge's message without the scan date every badge ends with, and
// whether that date was there.
func badgeMessage(badge shieldsBadge) (string, bool) {
	date := badgeDate.FindString(badge.Message)

	return strings.TrimSuffix(badge.Message, date), date != ""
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
		message, color            string
	}{
		{"a clean image", "g0efilter", grypeResult(t, 3), trivyResult(t, 3), "none", "brightgreen"},
		{
			"one vulnerability the scanners name and rate differently", "g0efilter",
			grypeResult(t, 0, withCVE(grypeMatch("GO-2026-0001", "Critical", "stdlib", "go1.27.4"), "CVE-2026-0001")),
			trivyResult(t, 0, trivyVuln("CVE-2026-0001", "HIGH", "stdlib", "v1.27.4", "")),
			"1 critical", "red",
		},
		{
			"findings each scanner alone reports", "g0efilter",
			grypeResult(t, 0, grypeMatch("CVE-2026-0002", "High", "a", "1"), grypeMatch("CVE-2026-0003", "Low", "b", "1")),
			trivyResult(t, 0, trivyVuln("CVE-2026-0004", "MEDIUM", "c", "1", "")),
			"1 high, 1 medium, 1 low", "orange",
		},
		{
			"only a medium", "g0efilter-controller", grypeResult(t, 0, grypeMatch("CVE-2026-0005", "Medium", "a", "1")),
			trivyResult(t, 0), "1 medium", "yellow",
		},
		{
			"only a severity no scanner knows", "g0efilter-controller",
			grypeResult(t, 0, grypeMatch("CVE-2026-0006", "", "a", "1")), trivyResult(t, 0),
			"1 unknown", "yellowgreen",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			badge := scanBadge(t, tc.image, map[string]string{"grype-" + tc.image: tc.grype, "trivy-" + tc.image: tc.trivy})

			label := map[string]string{"g0efilter": "agent", "g0efilter-controller": "controller"}[tc.image] +
				" vulns (amd64, arm64)"

			message, dated := badgeMessage(badge)
			if badge.SchemaVersion != 1 || badge.Label != label || message != tc.message || !dated ||
				badge.Color != tc.color {
				t.Errorf("badge = %+v, want label %q, message %q, color %q", badge, label, tc.message, tc.color)
			}
		})
	}
}

// A badge never shows a count as complete when a scan gave no result of its own, and
// shows the worse of the two platforms when they differ.
func TestImageScanBadgeReadsIncompleteUnlessEveryScanGaveItsOwnResult(t *testing.T) {
	t.Parallel()

	critical := grypeResult(t, 0, grypeMatch("CVE-2026-0001", "Critical", "stdlib", "go1.27.4"))
	controller := scanRef("g0efilter-controller")

	tests := []struct {
		name           string
		files          map[string]string
		message, color string
	}{
		{"a finding on one platform only", map[string]string{
			"grype-g0efilter-amd64": grypeResult(t, 0), "trivy-g0efilter": trivyResult(t, 0),
			"grype-g0efilter-arm64": grypeResult(t, 0, grypeMatch("CVE-2026-0002", "High", "a", "1")),
		}, "1 high", "orange"},
		{"a scan that did not finish", map[string]string{
			"grype-g0efilter": grypeResult(t, 0), "trivy-g0efilter-amd64": trivyResult(t, 0),
		}, "incomplete", "lightgrey"},
		{"an empty object", map[string]string{
			"grype-g0efilter": grypeResult(t, 0), "trivy-g0efilter-amd64": trivyResult(t, 0),
			"trivy-g0efilter-arm64.json": `{}`,
		}, "incomplete", "lightgrey"},
		{"another image's result", map[string]string{
			"grype-g0efilter": grypeResult(t, 0), "trivy-g0efilter-amd64": trivyResult(t, 0),
			"trivy-g0efilter-arm64.json": stamped(t, "trivy", trivyResult(t, 0), controller, "arm64"),
		}, "incomplete", "lightgrey"},
		{"another platform's result", map[string]string{
			"grype-g0efilter-amd64": grypeResult(t, 0), "trivy-g0efilter": trivyResult(t, 0),
			"grype-g0efilter-arm64.json": stamped(t, "grype", grypeResult(t, 0), scanRef("g0efilter"), "amd64"),
		}, "incomplete", "lightgrey"},
		{"another scanner's result", map[string]string{
			"grype-g0efilter-amd64": grypeResult(t, 0), "trivy-g0efilter": trivyResult(t, 0),
			"grype-g0efilter-arm64.json": stamped(t, "trivy", trivyResult(t, 0), scanRef("g0efilter"), "arm64"),
		}, "incomplete", "lightgrey"},
		{"findings while a scan did not finish", map[string]string{
			"grype-g0efilter": grypeResult(t, 0, grypeMatch("CVE-2026-0003", "Medium", "a", "1")),
		}, "incomplete: 1 medium", "lightgrey"},
		{
			"a critical while a scan did not finish",
			map[string]string{"grype-g0efilter": critical},
			"incomplete: 1 critical", "red",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			badge := scanBadge(t, "g0efilter", tc.files)
			if message, dated := badgeMessage(badge); message != tc.message || !dated || badge.Color != tc.color {
				t.Errorf("badge = %+v, want message %q, color %q", badge, tc.message, tc.color)
			}
		})
	}
}

func TestImageScanReportListsEveryFindingWithTheScannersThatFoundIt(t *testing.T) {
	t.Parallel()

	report := scanJQ(t, scanSummary(t, map[string]string{
		"grype-g0efilter": grypeResult(t, 2,
			grypeMatch("CVE-2026-0001", "Critical", "stdlib", "go1.27.4", "1.27.5"),
			grypeMatch("<script>alert(1)</script>", "High", "{% include x %}", "1|2"),
		),
		"trivy-g0efilter-amd64": trivyResult(t, 1,
			trivyVuln("CVE-2026-0001", "HIGH", "stdlib", "v1.27.4", "1.27.5")),
		"grype-g0efilter-controller": grypeResult(t, 0),
		"trivy-g0efilter-controller": trivyResult(t, 0),
	}), "report($repo)", "-r", "--arg", "repo", "example/app")

	for _, want := range []string{
		"g0efilter v1.2.3, scanned 2026-01-02 for linux/amd64 and linux/arm64 by Grype v1.0.0 and Trivy 0.9.0",
		"https://github.com/example/app/actions/workflows/image-scan.yaml",
		"`ghcr.io/example/g0efilter@sha256:" + scanDigestA + "`",
		"| Grype v1.0.0 | amd64 | 1 | 1 | 0 | 0 | 0 | 2 |",
		"| Grype v1.0.0 | arm64 | 1 | 1 | 0 | 0 | 0 | 2 |",
		"| Trivy 0.9.0 | amd64 | 0 | 1 | 0 | 0 | 0 | 1 |",
		"| Trivy 0.9.0 | arm64 | did not finish | | | | | |",
		"Incomplete: a scan above gave no result",
		"| critical | `CVE-2026-0001` | `stdlib` | `1.27.4` | `1.27.5` | Grype, Trivy | amd64, arm64 |",
		"| high | `?` | `?` | `?` |  | Grype | amd64, arm64 |",
		"## g0efilter-controller",
		"No known vulnerabilities in the scans that finished.",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}

	if strings.Count(report, "Incomplete:") != 1 {
		t.Errorf("report marks %d images incomplete, want only g0efilter:\n%s", strings.Count(report, "Incomplete:"), report)
	}

	for _, unsafe := range []string{"<script>", "{%", "1|2"} {
		if strings.Contains(report, unsafe) {
			t.Errorf("report carries scanner text %q verbatim", unsafe)
		}
	}
}

type alertCase struct {
	name   string
	files  map[string]string
	code   int
	want   []string
	absent []string
}

func alertCases(t *testing.T) []alertCase {
	t.Helper()

	critical := grypeResult(t, 0, grypeMatch("CVE-2026-0001", "Critical", "stdlib", "go1.27.4"))
	high := grypeResult(t, 0, grypeMatch("CVE-2026-0002", "High", "stdlib", "go1.27.4"))
	clean := map[string]string{
		"grype-g0efilter-controller": grypeResult(t, 0), "trivy-g0efilter-controller": trivyResult(t, 0),
	}
	with := func(files map[string]string) map[string]string {
		maps.Copy(files, clean)

		return files
	}

	return []alertCase{
		{"a critical finding", with(map[string]string{
			"grype-g0efilter": critical, "trivy-g0efilter": trivyResult(t, 0),
		}), 1, []string{"::error::image-scan: critical: g0efilter: CVE-2026-0001 in stdlib 1.27.4 on amd64 and arm64," +
			" found by Grype"}, nil},
		{"nothing worse than high", with(map[string]string{
			"grype-g0efilter": high, "trivy-g0efilter": trivyResult(t, 0),
		}), 0, []string{"no critical vulnerabilities"}, []string{"incomplete"}},
		{"a critical finding while a scan is missing", map[string]string{
			"grype-g0efilter": grypeResult(t, 0), "trivy-g0efilter": trivyResult(t, 0),
			"grype-g0efilter-controller-arm64": critical,
		}, 1, []string{
			"::warning::image-scan: incomplete coverage: g0efilter-controller: grype amd64 did not finish",
			"::error::image-scan: critical: g0efilter-controller: CVE-2026-0001 in stdlib 1.27.4 on arm64",
		}, nil},
		{"nothing critical while a scan is missing", with(map[string]string{"grype-g0efilter": high}), 0, []string{
			"::warning::image-scan: incomplete coverage: g0efilter: trivy amd64 did not finish",
			"no critical vulnerabilities in the scans that finished; coverage is incomplete",
		}, []string{"no critical vulnerabilities\n"}},
		{"an empty result", with(map[string]string{
			"grype-g0efilter": grypeResult(t, 0), "trivy-g0efilter-amd64": trivyResult(t, 0),
			"trivy-g0efilter-arm64.json": `{}`,
		}), 0, []string{
			"g0efilter: trivy arm64 gave no result for this image and platform",
			"coverage is incomplete",
		}, []string{"no critical vulnerabilities\n"}},
		{"a result that is not JSON", with(map[string]string{
			"grype-g0efilter": grypeResult(t, 0), "trivy-g0efilter-amd64": trivyResult(t, 0),
			"trivy-g0efilter-arm64.json": `not json`,
		}), 0, []string{"g0efilter: trivy arm64 gave no result", "coverage is incomplete"}, nil},
	}
}

// A scan that could not finish is no finding, so it never fails the alert; but it never
// lets the alert say there are no critical vulnerabilities either.
func TestImageScanAlertFailsOnlyOnACriticalVulnerability(t *testing.T) {
	t.Parallel()

	tests := alertCases(t)

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			files := scanFiles(t, tc.files)
			files["release.json"] = scanRelease

			out, code := runScript(t, scanEnv(t, nil), imageScan, "alert", writeScanFiles(t, files))
			if code != tc.code {
				t.Errorf("exit %d, want %d: %s", code, tc.code, out)
			}

			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("output lacks %q: %s", want, out)
				}
			}

			for _, unwanted := range tc.absent {
				if strings.Contains(out, unwanted) {
					t.Errorf("output holds %q: %s", unwanted, out)
				}
			}
		})
	}
}

// pagesGit stubs git for a first publish: no image-scans branch yet, and what is staged
// copied to capture, which the test then reads. Nothing changes, so nothing commits.
func pagesGit(capture string) string {
	return `case "$1" in
  ls-remote) exit 2 ;;
  worktree) mkdir -p "${@: -1}" ;;
  add) cp -r . ` + capture + ` ;;
  diff) exit 0 ;;
  *) exit 99 ;;
esac`
}

// A badge that kept an earlier count would look current, so a missing scan is
// published as incomplete rather than leaving the previous results in place.
func TestImageScanPublishesIncompleteBadgesWhileAScanIsMissing(t *testing.T) {
	t.Parallel()

	capture := filepath.Join(t.TempDir(), "pages")
	files := scanFiles(t, map[string]string{
		"grype-g0efilter": grypeResult(t, 0), "trivy-g0efilter": trivyResult(t, 0),
		"grype-g0efilter-controller": grypeResult(t, 0), "trivy-g0efilter-controller-amd64": trivyResult(t, 0),
	})
	files["release.json"] = scanRelease

	out, code := runScript(t, scanEnv(t, map[string]string{"git": pagesGit(capture)},
		append(scannerImages(), "GITHUB_REPOSITORY=example/app")...), imageScan, "publish", writeScanFiles(t, files))
	if code != 0 || !strings.Contains(out,
		"::warning::image-scan: incomplete coverage: g0efilter-controller: trivy arm64 did not finish") {
		t.Fatalf("exit %d, output %q; want a published run warning of the missing scan", code, out)
	}

	for image, want := range map[string]string{"g0efilter": "none", "g0efilter-controller": "incomplete"} {
		var badge shieldsBadge

		err := json.Unmarshal([]byte(readFile(t, filepath.Join(capture, "badges", image+".json"))), &badge)
		if message, dated := badgeMessage(badge); err != nil || message != want || !dated {
			t.Errorf("%s badge = %+v (%v), want message %q", image, badge, err, want)
		}
	}

	report := readFile(t, filepath.Join(capture, "README.md"))
	if !strings.Contains(report, "| arm64 | did not finish |") {
		t.Errorf("report does not show the missing scan:\n%s", report)
	}
}

func TestImageScanMarksTheBadgesUnverifiedWhenTheReleaseDidNotVerify(t *testing.T) {
	t.Parallel()

	capture := filepath.Join(t.TempDir(), "pages")

	out, code := runScript(t, scanEnv(t, map[string]string{"git": pagesGit(capture)}, "GITHUB_REPOSITORY=example/app"),
		imageScan, "unverified")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}

	for _, image := range []string{"g0efilter", "g0efilter-controller"} {
		var badge shieldsBadge

		err := json.Unmarshal([]byte(readFile(t, filepath.Join(capture, "badges", image+".json"))), &badge)
		if message, dated := badgeMessage(badge); err != nil || message != "unverified" || !dated ||
			badge.Color != "lightgrey" ||
			!strings.HasSuffix(badge.Label, " vulns (amd64, arm64)") {
			t.Errorf("%s badge = %+v (%v), want an unverified grey badge for both platforms", image, badge, err)
		}
	}

	if report := readFile(t, filepath.Join(capture, "README.md")); !strings.Contains(report, "could not be verified") {
		t.Errorf("report does not say the release did not verify:\n%s", report)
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

// scannerStub is docker answering as the scanner it runs: a clean result for the image
// and platform it was asked for, or for ref_override and arch_override if a test sets them.
func scannerStub(calls string) string {
	return `printf '%s\n' "$*" >> ` + calls + `
scanner=trivy prev="" platform="" ref=""
for arg; do
  [ "$prev" = --platform ] && platform="${arg#linux/}"
  case "$arg" in registry:*) scanner=grype ref="${arg#registry:}" ;; ghcr.io/*@sha256:*) ref="$arg" ;; esac
  prev="$arg"
done
ref="${ref_override:-$ref}" platform="${arch_override:-$platform}"
case "$scanner" in
  grype) jq -n --arg ref "$ref" --arg arch "$platform" '{matches: [], descriptor: {name: "grype"},
    source: {type: "image", target: {userInput: $ref, architecture: $arch}}}' ;;
  trivy) jq -n --arg ref "$ref" --arg arch "$platform" '{SchemaVersion: 2, ArtifactType: "container_image",
    ArtifactName: $ref, Results: [], Metadata: {ImageConfig: {architecture: $arch}}}' ;;
esac`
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

			log, code := runScript(t, scanEnv(t, map[string]string{"docker": scannerStub(calls)},
				scannerImages()...), imageScan, "scan", scanner, dir, out)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, log)
			}

			lines := strings.Split(strings.TrimSpace(readFile(t, calls)), "\n")
			if len(lines) != 4 {
				t.Fatalf("docker ran %d times, want once per image and platform: %q", len(lines), lines)
			}

			image := map[string]string{"grype": scanGrype, "trivy": scanTrivy}[scanner]
			for i, digest := range []string{scanDigestA, scanDigestA, scanDigestB, scanDigestB} {
				checkConfined(t, lines[i], image, digest)

				if want := "--platform linux/" + scanPlatforms()[i%2]; !strings.Contains(lines[i], want) {
					t.Errorf("docker %q lacks %q", lines[i], want)
				}
			}

			for _, name := range []string{"g0efilter", "g0efilter-controller"} {
				for _, arch := range scanPlatforms() {
					if !exists(filepath.Join(out, scanner+"-"+name+"-"+arch+".json")) {
						t.Errorf("no result for %s on %s", name, arch)
					}
				}
			}
		})
	}
}

func TestImageScanWarnsAndKeepsNoResultWhenAScanCannotFinish(t *testing.T) {
	t.Parallel()

	for name, docker := range map[string]string{
		"the scanner fails":                  `echo "net/http: TLS handshake timeout" >&2; exit 1`,
		"the scanner writes no JSON":         `echo "not json"`,
		"the scanner writes an empty object": `echo '{}'`,
		"the scanner writes another image's result": `ref_override=ghcr.io/example/other@sha256:` + scanDigestA +
			"\n" + scannerStub("/dev/null"),
		"the scanner writes another platform's result": "arch_override=s390x\n" + scannerStub("/dev/null"),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			calls := filepath.Join(t.TempDir(), "calls")
			dir := writeScanFiles(t, map[string]string{
				"release.json": scanRelease, "g0efilter.openvex.json": "{}", "g0efilter-controller.openvex.json": "{}",
			})
			out := t.TempDir()

			log, code := runScript(t, scanEnv(t, map[string]string{"docker": "echo x >> " + calls + "\n" + docker},
				scannerImages()...), imageScan, "scan", "trivy", dir, out)
			if code != 0 || strings.Count(log, "::warning::image-scan: trivy could not scan") != 4 {
				t.Errorf("exit %d, output %q; want exit 0 with a warning per image and platform", code, log)
			}

			if got := strings.Count(readFile(t, calls), "x"); got != 12 {
				t.Errorf("docker ran %d times, want three tries per image and platform", got)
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
		"release download v1.2.3 --repo Example/app --pattern *.openvex.json --dir",
		"attestation verify oci://ghcr.io/example/g0efilter:v1.2.3 --repo Example/app",
		"--source-ref refs/tags/v1.2.3 --signer-workflow Example/app/.github/workflows/release-build.yaml",
		"--predicate-type https://openvex.dev/ns/v0.2.0",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("gh calls lack %q:\n%s", want, calls)
		}
	}
}

// releaseGHStub answers attestation verify for the image named in its oci:// argument,
// with each predicate in GH_PREDICATES, and downloads GH_ASSET as each VEX asset.
func releaseGHStub() string {
	return `printf '%s\n' "$*" >> "$GH_LOG"
case "$1 $2" in
  "release view") echo "$GH_TAG" ;;
  "release download")
    prev=""
    for arg; do [ "$prev" = --dir ] && dir="$arg"; prev="$arg"; done
    mkdir -p "$dir"
    [ -n "${GH_NO_ASSET:-}" ] || for name in g0efilter g0efilter-controller; do
      printf '%s' "$GH_ASSET" > "$dir/$name.openvex.json"
    done ;;
  "attestation verify")
    [ -z "${GH_FAIL:-}" ] || exit 1
    for arg; do case "$arg" in oci://*) name="${arg##*/}"; name="${name%%:*}" ;; esac; done
    digest="$(jq -r --arg n "$name" '.[$n]' <<< "$GH_DIGESTS")"
    jq -n --arg d "$digest" --arg extra "${GH_EXTRA:-}" --argjson predicates "$GH_PREDICATES" '
      [$predicates[] | {verificationResult: {statement: {subject: [{digest: {sha256: $d}}], predicate: .}}}]
      + if $extra == "" then []
        else [{verificationResult: {statement: {subject: [{digest: {sha256: $extra}}]}}}] end' ;;
  *) exit 1 ;;
esac`
}

// SECURITY: only a VEX document the release workflow signed for the image, from the
// release's own tag, may suppress a finding; of several, the one the release attaches.
func TestImageScanReleaseVerifiesEachImagesVEXAttestation(t *testing.T) {
	t.Parallel()

	gh := releaseGHStub()
	digests := mustJSON(t, map[string]string{"g0efilter": scanDigestA, "g0efilter-controller": scanDigestB})
	vex := `{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}`
	earlier := `{"@context":"https://openvex.dev/ns/v0.2.0","timestamp":"2026-01-01T00:00:00Z","statements":[]}`

	tests := []struct {
		name string
		env  []string
		want string // in the output; a refusal unless it starts "pass: "
	}{
		{"every image's attestation verifies", nil, "pass: release v1.2.3"},
		{
			"a rerun signed two documents and the release attaches one of them",
			[]string{"GH_PREDICATES=[" + earlier + "," + vex + "]"},
			"pass: release v1.2.3",
		},
		{"a pre-release", []string{"GH_TAG=v1.2.3-rc.1"}, "is not a plain vX.Y.Z tag"},
		{"an attestation that does not verify", []string{"GH_FAIL=1"}, "could not verify the OpenVEX attestation"},
		{"attestations naming two digests", []string{"GH_EXTRA=" + scanDigestB}, "name no single digest"},
		{"a release attaching no VEX document", []string{"GH_NO_ASSET=1"}, "v1.2.3 attaches no g0efilter.openvex.json"},
		{"an attached document that is no OpenVEX", []string{"GH_ASSET={}"}, "is no OpenVEX document"},
		{
			"an attached document no attestation signed",
			[]string{"GH_PREDICATES=[" + earlier + "]"},
			"v1.2.3's g0efilter.openvex.json is not an OpenVEX document signed for g0efilter:v1.2.3",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			ghLog := filepath.Join(t.TempDir(), "gh")
			dir := filepath.Join(t.TempDir(), "release")

			env := append([]string{
				"GITHUB_REPOSITORY=Example/app", "GH_LOG=" + ghLog, "GH_TAG=v1.2.3", "GH_DIGESTS=" + digests,
				"GH_PREDICATES=[" + vex + "]", "GH_ASSET=" + vex,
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

var shellPlatforms = regexp.MustCompile(`(?m)^PLATFORMS=\(([^)]*)\)`)

// The scan covers every platform a release publishes, so a new one is scanned too.
func TestImageScanScansEveryPlatformAReleasePublishes(t *testing.T) {
	t.Parallel()

	platforms := func(path string) []string {
		match := shellPlatforms.FindStringSubmatch(readFile(t, filepath.Join("..", "..", path)))
		if match == nil {
			t.Fatalf("%s has no PLATFORMS=(...) list", path)
		}

		return strings.Fields(match[1])
	}

	scanned, released := platforms(imageScan), platforms("scripts/release.sh")
	if len(released) == 0 || !slices.Equal(scanned, released) {
		t.Errorf("image-scan.sh scans %v; release.sh publishes %v", scanned, released)
	}

	archs := make([]string, 0, len(scanned))
	for _, platform := range scanned {
		archs = append(archs, strings.TrimPrefix(platform, "linux/"))
	}

	if !slices.Equal(archs, scanPlatforms()) {
		t.Errorf("these tests stamp results for %v; image-scan.sh scans %v", scanPlatforms(), scanned)
	}
}

// renovateRuleMatch reports whether a rule matches an update of pkg, an image-scan.yaml
// pin a custom regex manager reads: certainly, or possibly where a matcher is not modeled.
func renovateRuleMatch(rule map[string]any, pkg, update string) (bool, bool) {
	accepted := map[string][]string{
		"matchPackageNames": {"*", pkg},
		"matchUpdateTypes":  {update},
		"matchDatasources":  {"docker"},
		"matchManagers":     {"custom.regex", "regex"},
	}
	certain := true

	for key, value := range rule {
		want, modeled := accepted[key]

		switch {
		case !strings.HasPrefix(key, "match"):
		case !modeled:
			certain = false
		case !slices.ContainsFunc(asList(value), func(v any) bool { return slices.Contains(want, fmt.Sprint(v)) }):
			return false, false
		}
	}

	return true, certain
}

func asList(value any) []any {
	if list, ok := value.([]any); ok {
		return list
	}

	return []any{value}
}

// renovateAutomerges applies rules in order, as Renovate does, so the last to set automerge
// wins. A rule that might match counts when it turns automerge on, only a certain one when off.
func renovateAutomerges(rules []map[string]any, pkg, update string) bool {
	automerge := false

	for _, rule := range rules {
		on, set := rule["automerge"].(bool)
		matches, certain := renovateRuleMatch(rule, pkg, update)

		if set && matches && (on || certain) {
			automerge = on
		}
	}

	return automerge
}

// SECURITY: a scanner runs third-party code on every scan, so no update to one, by
// version or by digest, merges without a person.
func TestRenovateHoldsEveryScannerUpdateForAPerson(t *testing.T) {
	t.Parallel()

	var config struct {
		PackageRules []map[string]any `json:"packageRules"`
	}

	err := json.Unmarshal([]byte(readFile(t, filepath.Join("..", "..", ".github", "renovate.json"))), &config)
	if err != nil {
		t.Fatal(err)
	}

	workflow := readFile(t, filepath.Join("..", "..", ".github", "workflows", "image-scan.yaml"))

	for _, scanner := range []string{"GRYPE_IMAGE", "TRIVY_IMAGE"} {
		match := regexp.MustCompile(`(?m)^\s*` + scanner + `:\s*'([^':@]+):`).FindStringSubmatch(workflow)
		if match == nil {
			t.Fatalf("image-scan.yaml pins no %s", scanner)
		}

		for _, update := range []string{"digest", "patch", "minor", "major"} {
			if renovateAutomerges(config.PackageRules, match[1], update) {
				t.Errorf("Renovate automerges a %s update of %s", update, match[1])
			}
		}
	}
}

// scanFixture is a scanner's real output, trimmed, from testdata/image-scan (see its README).
type scanFixture struct {
	scanner, file, ref, arch string
	findings                 int
}

const (
	fixtureV0112 = "ghcr.io/g0lab/g0efilter@sha256:1bfe59462bb3153c9c840cd1c5bee86045c40ffced934311a2d6e8812f86f8f6"
	fixtureV0100 = "ghcr.io/g0lab/g0efilter@sha256:9bbc56a546916a0e9017041f83cc4106d161919d8d885635250b85f9eee99da0"
)

func scanFixtures() []scanFixture {
	return []scanFixture{
		{"grype", "grype-v0.11.2-amd64.json", fixtureV0112, "amd64", 0},
		{"trivy", "trivy-v0.11.2-arm64.json", fixtureV0112, "arm64", 0},
		{"grype", "grype-v0.10.0-amd64.json", fixtureV0100, "amd64", 3},
		{"trivy", "trivy-v0.10.0-amd64.json", fixtureV0100, "amd64", 4},
	}
}

// Real findings: Grype names a Go finding by its GO- ID and Go's version as go1.27.1,
// Trivy by its CVE and v1.27.1, so the two merge into one finding at the higher severity.
func TestImageScanMergesRealFindingsFromBothScanners(t *testing.T) {
	t.Parallel()

	files := map[string]json.RawMessage{
		"release.json": json.RawMessage(`{"tag":"v0.10.0","images":[{"name":"g0efilter","ref":"` + fixtureV0100 + `"}]}`),
	}
	for _, scanner := range []string{"grype", "trivy"} {
		files[scanner+"-g0efilter-amd64.json"] = json.RawMessage(
			readFile(t, filepath.Join("testdata", "image-scan", scanner+"-v0.10.0-amd64.json")))
	}

	summary := scanJQ(t, mustJSON(t, files), "summary(.; $date; $grype; $trivy; $platforms)",
		"--arg", "date", "2026-01-02", "--arg", "grype", scanGrype, "--arg", "trivy", scanTrivy,
		"--argjson", "platforms", `["linux/amd64"]`)

	var badge shieldsBadge

	err := json.Unmarshal([]byte(scanJQ(t, summary, `badge("g0efilter")`)), &badge)
	if err != nil || badge.Message != "1 critical, 2 high, 2 medium, 1 unknown (2026-01-02)" || badge.Color != "red" {
		t.Errorf("badge = %+v (%v), want 1 critical, 2 high, 2 medium, 1 unknown in red", badge, err)
	}

	criticals := scanJQ(t, summary, "criticals", "-r")
	if want := "g0efilter: CVE-2026-78663 in stdlib 1.27.1 on amd64, found by Grype and Trivy\n"; criticals != want {
		t.Errorf("criticals = %q, want %q", criticals, want)
	}
}

// anotherDigest is ref with the last hex digit of its digest changed.
func anotherDigest(ref string) string {
	last := map[bool]string{true: "1", false: "0"}[strings.HasSuffix(ref, "0")]

	return ref[:len(ref)-1] + last
}

func TestImageScanAcceptsRealScannerOutputOnlyForItsOwnImageAndPlatform(t *testing.T) {
	t.Parallel()

	other := map[string]string{"amd64": "arm64", "arm64": "amd64"}

	for _, fx := range scanFixtures() {
		t.Run(fx.file, func(t *testing.T) {
			t.Parallel()

			doc := readFile(t, filepath.Join("testdata", "image-scan", fx.file))
			anotherScanner := map[string]string{"grype": "trivy", "trivy": "grype"}[fx.scanner]

			for _, tc := range []struct {
				scanner, ref, arch string
				valid              bool
			}{
				{fx.scanner, fx.ref, fx.arch, true},
				{fx.scanner, fx.ref, other[fx.arch], false},
				{fx.scanner, anotherDigest(fx.ref), fx.arch, false},
				{anotherScanner, fx.ref, fx.arch, false},
			} {
				got := strings.TrimSpace(scanJQ(t, doc, "valid($scanner; $ref; $platform)", "--arg", "scanner", tc.scanner,
					"--arg", "ref", tc.ref, "--arg", "platform", "linux/"+tc.arch))
				if got != strconv.FormatBool(tc.valid) {
					t.Errorf("valid(%s; %s; %s) = %s, want %v", tc.scanner, tc.ref, tc.arch, got, tc.valid)
				}
			}

			var result scanResult

			err := json.Unmarshal([]byte(scanJQ(t, doc, fx.scanner)), &result)
			if err != nil || len(result.Findings) != fx.findings {
				t.Errorf("%s reads %d findings (%v), want %d", fx.scanner, len(result.Findings), err, fx.findings)
			}
		})
	}
}

// The wrapper keeps a scanner's real output for the platform it covers, and treats the
// same output given for the other platform as a scan that gave no result.
func TestImageScanKeepsRealScannerOutputOnlyForThePlatformItCovers(t *testing.T) {
	t.Parallel()

	for _, fx := range scanFixtures() {
		t.Run(fx.file, func(t *testing.T) {
			t.Parallel()

			dir := writeScanFiles(t, map[string]string{
				"release.json":           `{"tag":"v0.11.2","images":[{"name":"g0efilter","ref":"` + fx.ref + `"}]}`,
				"g0efilter.openvex.json": `{"statements":[]}`,
			})
			out := t.TempDir()

			fixture, err := filepath.Abs(filepath.Join("testdata", "image-scan", fx.file))
			if err != nil {
				t.Fatal(err)
			}

			docker := "cat " + fixture

			log, code := runScript(t, scanEnv(t, map[string]string{"docker": docker}, scannerImages()...),
				imageScan, "scan", fx.scanner, dir, out)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, log)
			}

			if !exists(filepath.Join(out, fx.scanner+"-g0efilter-"+fx.arch+".json")) {
				t.Errorf("no result kept for %s: %s", fx.arch, log)
			}

			otherArch := map[string]string{"amd64": "arm64", "arm64": "amd64"}[fx.arch]
			if exists(filepath.Join(out, fx.scanner+"-g0efilter-"+otherArch+".json")) ||
				!strings.Contains(log, "could not scan "+fx.ref+" on linux/"+otherArch) {
				t.Errorf("the %s output was kept for %s too: %s", fx.arch, otherArch, log)
			}
		})
	}
}

package repo_test

import (
	"encoding/json"
	"encoding/xml"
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
	Suppressed []scanFinding `json:"suppressed"`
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

// suppressedID is the ID of the ith finding a VEX document suppressed in a test result.
func suppressedID(i int) string {
	return fmt.Sprintf("CVE-2026-9%03d", i)
}

// grypeResult lists ignored findings as Grype lists what VEX suppressed: with the
// status, but not the justification.
func grypeResult(t *testing.T, ignored int, matches ...map[string]any) string {
	t.Helper()

	// Grype writes an empty list, never null, when it finds nothing.
	set := make([]map[string]any, 0, ignored)

	for i := range ignored {
		match := grypeMatch(suppressedID(i), "Medium", "stdlib", "go1.27.4")
		match["appliedIgnoreRules"] = []map[string]string{{"namespace": "vex", "vex-status": "not_affected"}}
		set = append(set, match)
	}

	return mustJSON(t, map[string]any{"matches": append([]map[string]any{}, matches...), "ignoredMatches": set})
}

func trivyVuln(id, severity, pkg, version, fixed string) map[string]any {
	return map[string]any{
		"VulnerabilityID": id, "Severity": severity, "PkgName": pkg, "InstalledVersion": version, "FixedVersion": fixed,
	}
}

// trivyResult lists suppressed findings as Trivy lists what VEX suppressed, its Statement
// the justification.
func trivyResult(t *testing.T, suppressed int, vulns ...map[string]any) string {
	t.Helper()

	modified := make([]map[string]any, 0, suppressed)

	for i := range suppressed {
		modified = append(modified, map[string]any{
			"Type": "vulnerability", "Status": "not_affected", "Statement": "vulnerable_code_not_in_execute_path",
			"Source": "/vex.json", "Finding": trivyVuln(suppressedID(i), "MEDIUM", "stdlib", "v1.27.4", ""),
		})
	}

	return mustJSON(t, map[string]any{"Results": []map[string]any{{
		"Target": "app/g0efilter", "Class": "lang-pkgs", "Type": "gobinary",
		"Vulnerabilities": vulns, "ExperimentalModifiedFindings": modified,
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
		{"grype", grype, "grype", scanResult{Suppressed: make([]scanFinding, 1), Findings: []scanFinding{
			{"CVE-2026-0001", "low", "stdlib", "1.27.4", []string{"1.27.5"}},
			{"?", "unknown", "?", "?", []string{"?"}},
		}}},
		{"trivy", trivy, "trivy", scanResult{Suppressed: make([]scanFinding, 2), Findings: []scanFinding{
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

			if len(got.Suppressed) != len(tc.want.Suppressed) || !slices.EqualFunc(got.Findings, tc.want.Findings,
				func(a, b scanFinding) bool {
					return a.ID == b.ID && a.Severity == b.Severity && a.Package == b.Package &&
						a.Installed == b.Installed && slices.Equal(a.Fixed, b.Fixed)
				}) {
				t.Errorf("got %+v, want %+v", got, tc.want)
			}
		})
	}
}

// A finding's file and package kind reach the report too, so they keep a known shape.
func TestImageScanKeepsOnlyAFindingsFileAndKindOfAKnownShape(t *testing.T) {
	t.Parallel()

	match := grypeMatch("CVE-2026-0001", "High", "stdlib", "go1.27.4")
	match["artifact"] = map[string]any{
		"name": "stdlib", "version": "go1.27.4", "type": "go-module",
		"locations": []map[string]string{{"path": "/app/g0efilter"}, {"path": "/app/<b>|x"}},
	}

	type located struct {
		Where []string `json:"where"`
		Kind  string   `json:"kind"`
	}

	for name, tc := range map[string]struct {
		input, filter string
		want          []located
	}{
		"grype": {grypeResult(t, 0, match), "grype", []located{{[]string{"/?", "/app/g0efilter"}, "go"}}},
		"trivy": {mustJSON(t, map[string]any{"Results": []map[string]any{
			{
				"Target": "app/g0efilter-grants", "Class": "lang-pkgs", "Type": "gobinary",
				"Vulnerabilities": []map[string]any{trivyVuln("CVE-2026-0002", "HIGH", "a", "1", "")},
			},
			{
				"Target": "ghcr.io/example/g0efilter (debian 13.8)", "Class": "os-pkgs", "Type": "debian",
				"Vulnerabilities": []map[string]any{trivyVuln("CVE-2026-0003", "LOW", "b", "1", "")},
			},
			{
				"Target": "x", "Class": "lang-pkgs", "Type": "evil|<i>",
				"Vulnerabilities": []map[string]any{trivyVuln("CVE-2026-0004", "LOW", "c", "1", "")},
			},
		}}), "trivy", []located{{[]string{"/app/g0efilter-grants"}, "go"}, {[]string{}, "deb"}, {[]string{"/x"}, "?"}}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var got struct {
				Findings []located `json:"findings"`
			}

			err := json.Unmarshal([]byte(scanJQ(t, tc.input, tc.filter)), &got)
			if err != nil || !slices.EqualFunc(got.Findings, tc.want, func(a, b located) bool {
				return slices.Equal(a.Where, b.Where) && a.Kind == b.Kind
			}) {
				t.Errorf("got %+v (%v), want %+v", got.Findings, err, tc.want)
			}
		})
	}
}

// badgeSection is one colored section of a badge, as a reader sees it.
type badgeSection struct{ Text, Fill string }

const (
	badgeGrey  = "#9f9f9f"
	badgeLabel = "#555"
)

func severityFill(severity string) string {
	return map[string]string{
		"critical": "#e05d44", "high": "#fe7d37", "medium": "#dfb317", "low": "#a4a61d", "unknown": badgeGrey,
	}[severity]
}

// counted are the sections a badge shows for these counts, critical to low, and unknown
// only when it has any.
func counted(critical, high, medium, low, unknown int) []badgeSection {
	sections := []badgeSection{
		{"critical " + strconv.Itoa(critical), severityFill("critical")},
		{"high " + strconv.Itoa(high), severityFill("high")},
		{"medium " + strconv.Itoa(medium), severityFill("medium")},
		{"low " + strconv.Itoa(low), severityFill("low")},
	}
	if unknown > 0 {
		sections = append(sections, badgeSection{"unknown " + strconv.Itoa(unknown), severityFill("unknown")})
	}

	return sections
}

type svgRect struct {
	X     float64 `xml:"x,attr"`
	Width string  `xml:"width,attr"`
	Fill  string  `xml:"fill,attr"`
}

type svgText struct {
	Y     string `xml:"y,attr"`
	Value string `xml:",chardata"`
}

// parseBadge reads a badge's sections from its SVG: each section's rectangle and the
// text drawn over it, which must sit side by side and fill the badge.
func parseBadge(t *testing.T, doc string) []badgeSection {
	t.Helper()

	var svg struct {
		Width  float64 `xml:"width,attr"`
		Groups []struct {
			Rects []svgRect `xml:"rect"`
			Texts []svgText `xml:"text"`
		} `xml:"g"`
	}

	err := xml.Unmarshal([]byte(doc), &svg)
	if err != nil || len(svg.Groups) != 2 {
		t.Fatalf("badge is not a two-group SVG (%v):\n%s", err, doc)
	}

	rects := slices.DeleteFunc(svg.Groups[0].Rects, func(r svgRect) bool { return r.Fill == "url(#s)" })
	texts := slices.DeleteFunc(svg.Groups[1].Texts, func(text svgText) bool { return text.Y != "14" })

	if len(rects) != len(texts) {
		t.Fatalf("badge has %d sections but %d texts:\n%s", len(rects), len(texts), doc)
	}

	sections := make([]badgeSection, 0, len(rects))
	end := 0.0

	for i, rect := range rects {
		width, err := strconv.ParseFloat(rect.Width, 64)
		if err != nil || rect.X != end || width <= 0 {
			t.Fatalf("section %d starts at %v with width %q, want it at %v:\n%s", i, rect.X, rect.Width, end, doc)
		}

		end += width

		sections = append(sections, badgeSection{texts[i].Value, rect.Fill})
	}

	if end != svg.Width {
		t.Fatalf("sections fill %v of the badge's %v:\n%s", end, svg.Width, doc)
	}

	return sections
}

func scanBadge(t *testing.T, image string, files map[string]string) []badgeSection {
	t.Helper()

	return parseBadge(t, scanJQ(t, scanSummary(t, files), "badge($name)", "-r", "--arg", "name", image))
}

// wantBadge is the badge for image with these count sections and its last section.
func wantBadge(image string, counts []badgeSection, last string) []badgeSection {
	label := map[string]string{"g0efilter": "agent", "g0efilter-controller": "controller"}[image] +
		" vulns (amd64, arm64)"

	return append(append([]badgeSection{{label, badgeLabel}}, counts...), badgeSection{last, badgeGrey})
}

func TestImageScanBadgeCountsEachVulnerabilityOnceAtItsHighestSeverity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, image, grype, trivy string
		counts                    []badgeSection
	}{
		{"a clean image", "g0efilter", grypeResult(t, 3), trivyResult(t, 3), counted(0, 0, 0, 0, 0)},
		{
			"one vulnerability the scanners name and rate differently", "g0efilter",
			grypeResult(t, 0, withCVE(grypeMatch("GO-2026-0001", "Critical", "stdlib", "go1.27.4"), "CVE-2026-0001")),
			trivyResult(t, 0, trivyVuln("CVE-2026-0001", "HIGH", "stdlib", "v1.27.4", "")),
			counted(1, 0, 0, 0, 0),
		},
		{
			"findings each scanner alone reports", "g0efilter",
			grypeResult(t, 0, grypeMatch("CVE-2026-0002", "High", "a", "1"), grypeMatch("CVE-2026-0003", "Low", "b", "1")),
			trivyResult(t, 0, trivyVuln("CVE-2026-0004", "MEDIUM", "c", "1", "")),
			counted(0, 1, 1, 1, 0),
		},
		{
			"only a medium", "g0efilter-controller", grypeResult(t, 0, grypeMatch("CVE-2026-0005", "Medium", "a", "1")),
			trivyResult(t, 0), counted(0, 0, 1, 0, 0),
		},
		{
			"only a severity no scanner knows", "g0efilter-controller",
			grypeResult(t, 0, grypeMatch("CVE-2026-0006", "", "a", "1")), trivyResult(t, 0),
			counted(0, 0, 0, 0, 1),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := scanBadge(t, tc.image, map[string]string{"grype-" + tc.image: tc.grype, "trivy-" + tc.image: tc.trivy})
			if want := wantBadge(tc.image, tc.counts, "2026-01-02"); !slices.Equal(got, want) {
				t.Errorf("badge sections = %v, want %v", got, want)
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
	incomplete := "incomplete 2026-01-02"

	tests := []struct {
		name   string
		files  map[string]string
		counts []badgeSection
		last   string
	}{
		{"a finding on one platform only", map[string]string{
			"grype-g0efilter-amd64": grypeResult(t, 0), "trivy-g0efilter": trivyResult(t, 0),
			"grype-g0efilter-arm64": grypeResult(t, 0, grypeMatch("CVE-2026-0002", "High", "a", "1")),
		}, counted(0, 1, 0, 0, 0), "2026-01-02"},
		{"a scan that did not finish", map[string]string{
			"grype-g0efilter": grypeResult(t, 0), "trivy-g0efilter-amd64": trivyResult(t, 0),
		}, counted(0, 0, 0, 0, 0), incomplete},
		{"an empty object", map[string]string{
			"grype-g0efilter": grypeResult(t, 0), "trivy-g0efilter-amd64": trivyResult(t, 0),
			"trivy-g0efilter-arm64.json": `{}`,
		}, counted(0, 0, 0, 0, 0), incomplete},
		{"another image's result", map[string]string{
			"grype-g0efilter": grypeResult(t, 0), "trivy-g0efilter-amd64": trivyResult(t, 0),
			"trivy-g0efilter-arm64.json": stamped(t, "trivy", trivyResult(t, 0), controller, "arm64"),
		}, counted(0, 0, 0, 0, 0), incomplete},
		{"another platform's result", map[string]string{
			"grype-g0efilter-amd64": grypeResult(t, 0), "trivy-g0efilter": trivyResult(t, 0),
			"grype-g0efilter-arm64.json": stamped(t, "grype", grypeResult(t, 0), scanRef("g0efilter"), "amd64"),
		}, counted(0, 0, 0, 0, 0), incomplete},
		{"another scanner's result", map[string]string{
			"grype-g0efilter-amd64": grypeResult(t, 0), "trivy-g0efilter": trivyResult(t, 0),
			"grype-g0efilter-arm64.json": stamped(t, "trivy", trivyResult(t, 0), scanRef("g0efilter"), "arm64"),
		}, counted(0, 0, 0, 0, 0), incomplete},
		{"findings while a scan did not finish", map[string]string{
			"grype-g0efilter": grypeResult(t, 0, grypeMatch("CVE-2026-0003", "Medium", "a", "1")),
		}, counted(0, 0, 1, 0, 0), incomplete},
		{
			"a critical while a scan did not finish",
			map[string]string{"grype-g0efilter": critical},
			counted(1, 0, 0, 0, 0), incomplete,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got := scanBadge(t, "g0efilter", tc.files)
			if want := wantBadge("g0efilter", tc.counts, tc.last); !slices.Equal(got, want) {
				t.Errorf("badge sections = %v, want %v", got, want)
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
		"| critical | [`CVE-2026-0001`](https://osv.dev/vulnerability/CVE-2026-0001) | `stdlib` | `1.27.4` | `1.27.5` " +
			"| `/app/g0efilter` (go) | Grype, Trivy | amd64, arm64 |",
		"| high | `?` | `?` | `?` |  |  | Grype | amd64, arm64 |",
		"### Suppressed by VEX",
		"| medium | [`" + suppressedID(0) + "`](https://osv.dev/vulnerability/" + suppressedID(0) + ") | `stdlib` " +
			"| `1.27.4` | not_affected | `vulnerable_code_not_in_execute_path` | `/app/g0efilter` (go) | Grype, Trivy " +
			"| amd64, arm64 |",
		"| medium | [`" + suppressedID(1) + "`](https://osv.dev/vulnerability/" + suppressedID(1) + ") | `stdlib` " +
			"| `1.27.4` | not_affected |  |  | Grype | amd64, arm64 |",
		"## g0efilter-controller",
		"No known vulnerabilities in the scans that finished.",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}

	for marker, want := range map[string]int{"Incomplete:": 1, "### Suppressed by VEX": 1} {
		if got := strings.Count(report, marker); got != want {
			t.Errorf("report holds %q %d times, want %d, for g0efilter alone:\n%s", marker, got, want, report)
		}
	}

	for _, unsafe := range []string{"<script>", "{%", "1|2"} {
		if strings.Contains(report, unsafe) {
			t.Errorf("report carries scanner text %q verbatim", unsafe)
		}
	}
}

// Trivy reports a vulnerability once for each binary it is in, and the agent image holds two.
func TestImageScanReportCountsAVulnerabilityInSeveralFilesOnce(t *testing.T) {
	t.Parallel()

	suppressed := map[string]any{
		"Type": "vulnerability", "Status": "not_affected", "Statement": "vulnerable_code_not_in_execute_path",
		"Source": "/vex.json", "Finding": trivyVuln(suppressedID(0), "MEDIUM", "stdlib", "v1.27.4", ""),
	}
	targets := []string{"app/g0efilter", "app/g0efilter-grants"}
	results := make([]map[string]any, 0, len(targets))

	for _, target := range targets {
		results = append(results, map[string]any{
			"Target": target, "Class": "lang-pkgs", "Type": "gobinary",
			"Vulnerabilities": []map[string]any{
				trivyVuln("CVE-2026-0001", "UNKNOWN", "golang.org/x/net", "v0.63.0", "0.64.0"),
			},
			"ExperimentalModifiedFindings": []map[string]any{suppressed},
		})
	}

	report := scanJQ(t, scanSummary(t, map[string]string{
		"grype-g0efilter":            grypeResult(t, 0),
		"trivy-g0efilter":            mustJSON(t, map[string]any{"Results": results}),
		"grype-g0efilter-controller": grypeResult(t, 0),
		"trivy-g0efilter-controller": trivyResult(t, 0),
	}), "report($repo)", "-r", "--arg", "repo", "example/app")

	for _, want := range []string{
		"| Trivy 0.9.0 | amd64 | 0 | 0 | 0 | 0 | 1 | 1 |",
		"| Trivy 0.9.0 | arm64 | 0 | 0 | 0 | 0 | 1 | 1 |",
		"| `golang.org/x/net` | `v0.63.0` | `0.64.0` | `/app/g0efilter` `/app/g0efilter-grants` (go) | Trivy |",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("report lacks %q:\n%s", want, report)
		}
	}
}

// Real output: Grype gives a suppressed finding's status, Trivy also its justification,
// and the image's signed VEX document both; the report shows the document's verdict.
func TestImageScanReportShowsWhatVEXSuppressedWithItsSignedVerdict(t *testing.T) {
	t.Parallel()

	fixture := func(name string) json.RawMessage {
		return json.RawMessage(readFile(t, filepath.Join("testdata", "image-scan", name)))
	}

	for name, tc := range map[string]struct {
		vex           json.RawMessage
		justification string
	}{
		"the document the release signed": {fixture("v0.10.0-test.openvex.json"), "vulnerable_code_not_in_execute_path"},
		"a document that differs from the scanner": {json.RawMessage(`{"statements":[{"vulnerability":` +
			`{"name":"GO-2026-6612","aliases":["CVE-2026-78663"]},"status":"not_affected",` +
			`"justification":"component_not_present"}]}`), "component_not_present"},
		"no document, so Trivy's justification": {nil, "vulnerable_code_not_in_execute_path"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			files := map[string]json.RawMessage{
				"release.json": json.RawMessage(`{"tag":"v0.10.0","images":[{"name":"g0efilter","ref":"` +
					fixtureV0100 + `"}]}`),
				"grype-g0efilter-amd64.json": fixture("grype-v0.10.0-amd64-vex.json"),
				"trivy-g0efilter-amd64.json": fixture("trivy-v0.10.0-amd64-vex.json"),
			}
			if tc.vex != nil {
				files["g0efilter.openvex.json"] = tc.vex
			}

			summary := scanJQ(t, mustJSON(t, files), "summary(.; $date; $grype; $trivy; $platforms)",
				"--arg", "date", "2026-01-02", "--arg", "grype", scanGrype, "--arg", "trivy", scanTrivy,
				"--argjson", "platforms", `["linux/amd64"]`)
			report := scanJQ(t, summary, "report($repo)", "-r", "--arg", "repo", "example/app")

			for _, want := range []string{
				"| high | [`CVE-2026-78659`](https://osv.dev/vulnerability/CVE-2026-78659) | `stdlib` | `1.27.1` " +
					"| `1.27.2` | `/app/g0efilter` (go) | Grype | amd64 |",
				"| critical | [`CVE-2026-78663`](https://osv.dev/vulnerability/CVE-2026-78663) | `stdlib` | `1.27.1` " +
					"| not_affected | `" + tc.justification + "` | `/app/g0efilter` (go) | Grype, Trivy | amd64 |",
			} {
				if !strings.Contains(report, want) {
					t.Errorf("report lacks %q:\n%s", want, report)
				}
			}
		})
	}
}

// The run's summary page shows a pull request what publishing would, and the script
// refuses a run with nowhere to write it.
func TestImageScanWritesTheReportToTheRunsSummaryPage(t *testing.T) {
	t.Parallel()

	files := scanFiles(t, map[string]string{
		"grype-g0efilter": grypeResult(t, 0, grypeMatch("CVE-2026-0001", "High", "stdlib", "go1.27.4")),
		"trivy-g0efilter": trivyResult(t, 0), "grype-g0efilter-controller": grypeResult(t, 0),
		"trivy-g0efilter-controller": trivyResult(t, 0),
	})
	files["release.json"] = scanRelease
	dir := writeScanFiles(t, files)
	page := filepath.Join(t.TempDir(), "summary.md")

	env := append(scannerImages(), "GITHUB_REPOSITORY=example/app")

	out, code := runScript(t, scanEnv(t, nil, append(env, "GITHUB_STEP_SUMMARY="+page)...), imageScan, "report", dir)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}

	report := readFile(t, page)
	for _, want := range []string{
		"# Image vulnerability scans", "## g0efilter-controller",
		"| high | [`CVE-2026-0001`](https://osv.dev/vulnerability/CVE-2026-0001) | `stdlib` |",
	} {
		if !strings.Contains(report, want) {
			t.Errorf("summary page lacks %q:\n%s", want, report)
		}
	}

	out, code = runScript(t, scanEnv(t, nil, env...), imageScan, "report", dir)
	if code != 1 || !strings.Contains(out, "::error::image-scan: GITHUB_STEP_SUMMARY is not set") {
		t.Errorf("exit %d, output %q; want a refusal with no summary page to write", code, out)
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

// latestRelease stubs gh: tag is the latest release, and any other call fails.
func latestRelease(tag string) string {
	return `[ "$1 $2" = "release view" ] && echo ` + tag + ` || exit 99`
}

// A run scheduled before a release can finish after the release's own, which already
// published: it must leave that release's badges, whether it scanned or failed to verify.
func TestImageScanLeavesTheBadgesOfANewerReleaseAlone(t *testing.T) {
	t.Parallel()

	files := scanFiles(t, map[string]string{
		"grype-g0efilter": grypeResult(t, 0), "trivy-g0efilter": trivyResult(t, 0),
		"grype-g0efilter-controller": grypeResult(t, 0), "trivy-g0efilter-controller": trivyResult(t, 0),
	})
	files["release.json"] = scanRelease

	for name, args := range map[string][]string{
		"a scan of the older release":         {"publish", writeScanFiles(t, files)},
		"the older release failing to verify": {"unverified", "v1.2.3"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			capture := filepath.Join(t.TempDir(), "pages")
			stubs := map[string]string{"git": pagesGit(capture), "gh": latestRelease("v1.2.4")}

			out, code := runScript(t, scanEnv(t, stubs, append(scannerImages(), "GITHUB_REPOSITORY=example/app")...),
				imageScan, args...)
			if code != 0 || !strings.Contains(out, "v1.2.3 is no longer the latest release, v1.2.4 is") {
				t.Fatalf("exit %d, output %q; want a warning that v1.2.4 replaced it", code, out)
			}

			if exists(capture) {
				t.Errorf("a superseded run staged the badges")
			}
		})
	}
}

// The tag goes to the job's output before anything is verified, so a release that then
// fails to verify can still be told apart from a newer one.
func TestImageScanNamesTheReleaseBeforeVerifyingIt(t *testing.T) {
	t.Parallel()

	output := filepath.Join(t.TempDir(), "output")
	stubs := map[string]string{"gh": latestRelease("v1.2.3")}

	out, code := runScript(t, scanEnv(t, stubs, "GITHUB_REPOSITORY=example/app", "GITHUB_OUTPUT="+output),
		imageScan, "release", t.TempDir())
	if code != 1 || !strings.Contains(out, "could not download the VEX documents attached to v1.2.3") {
		t.Fatalf("exit %d, output %q; want the download to fail after the lookup", code, out)
	}

	if got := readFile(t, output); got != "tag=v1.2.3\n" {
		t.Errorf("GITHUB_OUTPUT = %q, want the release's tag", got)
	}
}

// pagesGit stubs git: an old shields.io badge in the worktree, which publishing must
// clear, and what is staged copied to capture for the test to read. Nothing commits.
func pagesGit(capture string) string {
	return `case "$1" in
  ls-remote) exit 2 ;;
  worktree) mkdir -p "${@: -1}/badges" && echo '{}' > "${@: -1}/badges/g0efilter.json" ;;
  add) cp -r . ` + capture + ` ;;
  diff) exit 0 ;;
  *) exit 99 ;;
esac`
}

// publishedBadges reads each badge publishing staged, and fails on any other file there.
func publishedBadges(t *testing.T, capture string) map[string][]badgeSection {
	t.Helper()

	entries, err := os.ReadDir(filepath.Join(capture, "badges"))
	if err != nil {
		t.Fatal(err)
	}

	badges := map[string][]badgeSection{}

	for _, entry := range entries {
		image, ok := strings.CutSuffix(entry.Name(), ".svg")
		if !ok {
			t.Errorf("publishing left %s among the badges", entry.Name())

			continue
		}

		badges[image] = parseBadge(t, readFile(t, filepath.Join(capture, "badges", entry.Name())))
	}

	return badges
}

var scanDay = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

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

	stubs := map[string]string{"git": pagesGit(capture), "gh": latestRelease("v1.2.3")}

	out, code := runScript(t, scanEnv(t, stubs, append(scannerImages(), "GITHUB_REPOSITORY=example/app")...),
		imageScan, "publish", writeScanFiles(t, files))
	if code != 0 || !strings.Contains(out,
		"::warning::image-scan: incomplete coverage: g0efilter-controller: trivy arm64 did not finish") {
		t.Fatalf("exit %d, output %q; want a published run warning of the missing scan", code, out)
	}

	badges := publishedBadges(t, capture)

	for image, incomplete := range map[string]bool{"g0efilter": false, "g0efilter-controller": true} {
		sections := badges[image]
		if len(sections) != 6 || !slices.Equal(sections[1:5], counted(0, 0, 0, 0, 0)) {
			t.Fatalf("%s badge = %v, want every count at 0 and the scan date", image, sections)
		}

		day, wasIncomplete := strings.CutPrefix(sections[5].Text, "incomplete ")
		if !scanDay.MatchString(day) || wasIncomplete != incomplete {
			t.Errorf("%s badge ends %q, want the scan date, marked incomplete: %v", image, sections[5].Text, incomplete)
		}
	}

	report := readFile(t, filepath.Join(capture, "README.md"))
	if !strings.Contains(report, "| arm64 | did not finish |") {
		t.Errorf("report does not show the missing scan:\n%s", report)
	}
}

func TestImageScanMarksTheBadgesUnverifiedWhenTheReleaseDidNotVerify(t *testing.T) {
	t.Parallel()

	unverifiedBadges(t, []string{"unverified", "v1.2.3"})
}

// A failed lookup names no release and says nothing of any, so the badges must keep the
// last result, which carries its own date.
func TestImageScanMarksNothingUnverifiedWithoutARelease(t *testing.T) {
	t.Parallel()

	for name, args := range map[string][]string{"no tag": {"unverified"}, "an empty tag": {"unverified", ""}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			capture := filepath.Join(t.TempDir(), "pages")
			stubs := map[string]string{"git": pagesGit(capture), "gh": latestRelease("v1.2.3")}

			out, code := runScript(t, scanEnv(t, stubs, "GITHUB_REPOSITORY=example/app"), imageScan, args...)
			if code != 1 || !strings.Contains(out, "::error::image-scan: usage:") || exists(capture) {
				t.Errorf("exit %d, output %q, staged %v; want a refusal that stages nothing", code, out, exists(capture))
			}
		})
	}
}

// The publish job must not start when the release job failed before naming a release.
func TestImageScanPublishesOnlyForAReleaseItNamed(t *testing.T) {
	t.Parallel()

	content, err := os.ReadFile(filepath.Join("..", "..", ".github", "workflows", "image-scan.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	var parsed workflow

	err = yaml.Unmarshal(content, &parsed)
	if err != nil {
		t.Fatal(err)
	}

	want := "(needs.release.result == 'success' || needs.release.outputs.tag != '')"
	if got := parsed.Jobs["publish"].If; !strings.Contains(got, want) {
		t.Errorf("publish runs if %q, want it to require %s", got, want)
	}
}

func unverifiedBadges(t *testing.T, args []string) {
	t.Helper()

	capture := filepath.Join(t.TempDir(), "pages")
	stubs := map[string]string{"git": pagesGit(capture), "gh": latestRelease("v1.2.3")}

	out, code := runScript(t, scanEnv(t, stubs, "GITHUB_REPOSITORY=example/app"), imageScan, args...)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, out)
	}

	badges := publishedBadges(t, capture)

	for _, image := range []string{"g0efilter", "g0efilter-controller"} {
		sections := badges[image]

		day, unverified := "", false
		if len(sections) == 2 {
			day, unverified = strings.CutPrefix(sections[1].Text, "unverified ")
		}

		if !unverified || !scanDay.MatchString(day) || sections[1].Fill != badgeGrey ||
			!strings.HasSuffix(sections[0].Text, " vulns (amd64, arm64)") {
			t.Errorf("%s badge = %v, want an unverified grey badge for both platforms", image, sections)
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
    ArtifactName: $ref, Results: [{Target: "app/g0efilter", Class: "lang-pkgs", Type: "gobinary"}],
    Metadata: {ImageConfig: {architecture: $arch}}}' ;;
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
		{"grype", "grype-v0.10.0-amd64-vex.json", fixtureV0100, "amd64", 3},
		{"trivy", "trivy-v0.10.0-amd64-vex.json", fixtureV0100, "amd64", 3},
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

	badge := parseBadge(t, scanJQ(t, summary, `badge("g0efilter")`, "-r"))
	if len(badge) != 7 || !slices.Equal(badge[1:6], counted(1, 2, 2, 0, 1)) || badge[6].Text != "2026-01-02" {
		t.Errorf("badge = %v, want 1 critical, 2 high, 2 medium, 0 low and 1 unknown", badge)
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

// An entry that is empty, truncated or of the wrong type would otherwise read as a
// clean scan, so a result counts only when every entry has the shape its scanner writes.
func TestImageScanRefusesAResultWhoseEntriesAreNotTheScannersShape(t *testing.T) {
	t.Parallel()

	type doc = map[string]any

	const modified = "ExperimentalModifiedFindings"

	ref := scanRef("g0efilter")
	results := func(entries ...any) doc { return doc{"Results": entries} }
	matches := func(found ...any) doc { return doc{"matches": found} }
	entry := func(field string, value any) doc {
		out := doc{"Target": "app/g0efilter", "Class": "lang-pkgs", "Type": "gobinary"}
		if field != "" {
			out[field] = value
		}

		return out
	}

	for name, tc := range map[string]struct {
		scanner string
		doc     doc
		valid   bool
	}{
		"Trivy, an entry for each target":            {"trivy", results(entry("", nil)), true},
		"Trivy, an empty entry":                      {"trivy", results(doc{}), false},
		"Trivy, an entry without its target":         {"trivy", results(entry("Target", "")), false},
		"Trivy, findings that are not a list":        {"trivy", results(entry("Vulnerabilities", doc{})), false},
		"Trivy, suppressions not of its shape":       {"trivy", results(entry(modified, []any{"x"})), false},
		"Trivy, no results at all":                   {"trivy", doc{"Results": []any{}}, false},
		"Trivy, no results key":                      {"trivy", doc{}, false},
		"Grype, matches of its shape":                {"grype", matches(grypeMatch("CVE-2026-0001", "High", "a", "1")), true},
		"Grype, a match that is not an object":       {"grype", matches("x"), false},
		"Grype, a match without its artifact":        {"grype", matches(doc{"vulnerability": doc{}}), false},
		"Grype, ignored matches that are not a list": {"grype", doc{"matches": []any{}, "ignoredMatches": doc{}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			doc := stamped(t, tc.scanner, mustJSON(t, tc.doc), ref, "amd64")

			got := strings.TrimSpace(scanJQ(t, doc, "valid($scanner; $ref; $platform)",
				"--arg", "scanner", tc.scanner, "--arg", "ref", ref, "--arg", "platform", "linux/amd64"))
			if got != strconv.FormatBool(tc.valid) {
				t.Errorf("valid = %s, want %v", got, tc.valid)
			}
		})
	}
}

// One scan that cannot be read must not take the others down: its scan reads as giving
// no result, and a critical another scanner found still fails the alert.
func TestImageScanKeepsTheOtherScansWhenOneCannotBeRead(t *testing.T) {
	t.Parallel()

	// Of Grype's shape, but a fix that is not an object breaks reading its findings.
	unreadable := mustJSON(t, map[string]any{"matches": []any{map[string]any{
		"vulnerability": map[string]any{"id": "CVE-2026-0007", "severity": "High", "fix": "1.0"},
		"artifact":      map[string]any{"name": "a", "version": "1"},
	}}})

	files := scanFiles(t, map[string]string{
		"grype-g0efilter-amd64": unreadable, "grype-g0efilter-arm64": grypeResult(t, 0),
		"trivy-g0efilter":            trivyResult(t, 0, trivyVuln("CVE-2026-0001", "CRITICAL", "stdlib", "v1.27.4", "")),
		"grype-g0efilter-controller": grypeResult(t, 0), "trivy-g0efilter-controller": trivyResult(t, 0),
	})
	files["release.json"] = scanRelease

	out, code := runScript(t, scanEnv(t, nil), imageScan, "alert", writeScanFiles(t, files))

	for _, want := range []string{
		"::warning::image-scan: incomplete coverage: g0efilter: grype amd64 gave no result for this image and platform",
		"::error::image-scan: critical: g0efilter: CVE-2026-0001 in stdlib 1.27.4 on amd64 and arm64, found by Trivy",
	} {
		if code != 1 || !strings.Contains(out, want) {
			t.Errorf("exit %d, want 1 with %q:\n%s", code, want, out)
		}
	}

	raw := map[string]string{}

	for name, content := range files {
		if name != "release.json" {
			raw[name] = content
		}
	}

	badge := scanBadge(t, "g0efilter", raw)
	if want := wantBadge("g0efilter", counted(1, 0, 0, 0, 0), "incomplete 2026-01-02"); !slices.Equal(badge, want) {
		t.Errorf("badge sections = %v, want %v", badge, want)
	}
}

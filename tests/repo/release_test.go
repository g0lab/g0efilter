package repo_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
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

var (
	releaseImage    = regexp.MustCompile(`(?m)^\s*'([a-z0-9-]+)\|([^|]+)\|([^|]+)\|[^']*'$`)
	releaseBinaries = regexp.MustCompile(`(?m)^BINARIES=\(([^)]*)\)$`)
	prebuiltCopy    = regexp.MustCompile(`(?m)^COPY \$\{TARGETPLATFORM\}/(\S+) `)
)

type releaseCommit struct {
	SHA     string  `json:"sha"`
	Message string  `json:"message"`
	Login   *string `json:"login"`
}

// releaseNotes runs scripts/release-notes.jq as release.sh does, on commits given
// one JSON object per line, as gh api --paginate --jq prints them.
func releaseNotes(t *testing.T, commits []releaseCommit) string {
	t.Helper()

	jq, err := exec.LookPath("jq")
	if err != nil {
		t.Fatalf("jq is required: %v", err)
	}

	var in bytes.Buffer

	for _, c := range commits {
		line, err := json.Marshal(c)
		if err != nil {
			t.Fatalf("marshal %+v: %v", c, err)
		}

		in.Write(append(line, '\n'))
	}

	//nolint:gosec // jq from PATH with fixed arguments
	cmd := exec.CommandContext(t.Context(), jq, "-s", "-j", "-f", filepath.Join("..", "..", "scripts", "release-notes.jq"))
	cmd.Stdin = &in

	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("release-notes.jq: %v", err)
	}

	return string(out)
}

// Earlier releases' notes, which GoReleaser wrote, set the format: subjects sorted,
// each listed under the first group whose pattern it matches.
func TestReleaseNotesSortCommitsIntoTheFirstGroupTheyMatch(t *testing.T) {
	t.Parallel()

	commits := []releaseCommit{
		{"c1", "fix: refuse an empty policy", new("example-dev")},
		{"c2", "feat(api)!: drop the v1 routes\n\nBREAKING CHANGE: the body is ignored.", new("example-dev")},
		{"c3", "test: cover the parser", new("example-dev")},
		{"c4", "Merge pull request #7 from example/topic", new("example-dev")},
		{"c5", "chore(deps): update module example.com/lib to v1.2.0", new("example-bot[bot]")},
		{"c6", "docs: explain the grants", nil},
		{"c7", "security: pin the base image", new("example-dev")},
		{"c8", "feat: add a health endpoint", new("example-dev")},
		{"c9", "refactor: split the loader", new("example-dev")},
		{"c10", "Style: wrap long lines", new("example-dev")},
		{"c11", "fix the merge conflict in the docs", new("example-dev")},
		{"c12", "feature: not a conventional prefix", new("example-dev")},
		{"c13", "perf: cache the rule set", nil},
		{"c14", "CI: run on arm64", new("example-dev")},
	}

	want := strings.Join([]string{
		"## Changelog",
		"### Added",
		"* c2: feat(api)!: drop the v1 routes (@example-dev)",
		"* c8: feat: add a health endpoint (@example-dev)",
		"### Security",
		"* c7: security: pin the base image (@example-dev)",
		"### Fixed",
		"* c1: fix: refuse an empty policy (@example-dev)",
		"### Changed",
		"* c5: chore(deps): update module example.com/lib to v1.2.0 (@example-bot[bot])",
		"* c13: perf: cache the rule set",
		"* c9: refactor: split the loader (@example-dev)",
		"### Documentation",
		"* c6: docs: explain the grants",
		"### Other",
		"* c12: feature: not a conventional prefix (@example-dev)",
	}, "\n") + "\n\n"

	if got := releaseNotes(t, commits); got != want {
		t.Errorf("notes:\n%s\nwant:\n%s", got, want)
	}
}

func TestReleaseNotesWithNoCommitsHoldOnlyTheHeading(t *testing.T) {
	t.Parallel()

	if got := releaseNotes(t, nil); got != "## Changelog\n\n" {
		t.Errorf("notes = %q, want only the heading", got)
	}
}

// Each refusal comes before anything is built, pushed or published.
func TestReleaseRefusesAnythingButAStepAndAPlainTag(t *testing.T) {
	t.Parallel()

	for name, args := range map[string][]string{
		"no arguments":              nil,
		"no tag":                    {"artifacts"},
		"an unknown step":           {"deploy", "v1.2.3"},
		"a prerelease tag":          {"artifacts", "v1.2.3-rc.1"},
		"a tag without the v":       {"images", "1.2.3"},
		"a leading zero":            {"publish", "v01.2.3"},
		"a two-part version":        {"artifacts", "v1.2"},
		"an extra argument":         {"artifacts", "v1.2.3", "extra"},
		"a tag with a newline":      {"publish", "v1.2.3\nv1.2.4"},
		"a tag that does not exist": {"artifacts", "v999.999.999"},
		"a draft with digests":      {"draft", "v1.2.3", "{}"},
		"a verify without digests":  {"verify", "v1.2.3"},
		"a promote with extras":     {"promote", "v1.2.3", "{}", "extra"},
		"sboms without digests":     {"sboms", "v1.2.3"},
		"provenance without bundle": {"provenance", "v1.2.3", "archives"},
		"provenance of a new kind":  {"provenance", "v1.2.3", "images", "bundle.json"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, nil, "scripts/release.sh", args...)
			if code != 1 || !strings.Contains(out, "::error::release:") {
				t.Errorf("exit %d, output %q; want exit 1 with an ::error::", code, out)
			}
		})
	}
}

// release.sh lays each image's context out with the binaries its Containerfile's
// prebuilt stage copies, all of which it builds; a mismatch fails only at release.
func TestReleaseImagesHoldWhatTheirContainerfilesCopy(t *testing.T) {
	t.Parallel()

	script := readFile(t, filepath.Join("..", "..", "scripts", "release.sh"))

	built := releaseBinaries.FindStringSubmatch(script)
	if built == nil {
		t.Fatal("release.sh defines no BINARIES list")
	}

	var binaries []string

	for entry := range strings.FieldsSeq(built[1]) {
		_, binary, _ := strings.Cut(entry, ":")
		binaries = append(binaries, binary)
	}

	images := releaseImage.FindAllStringSubmatch(script, -1)
	if len(images) < 2 {
		t.Fatalf("release.sh lists %d images; the pattern no longer matches", len(images))
	}

	for _, image := range images {
		name, containerfile, inContext := image[1], image[2], strings.Fields(image[3])

		var copied []string
		for _, match := range prebuiltCopy.FindAllStringSubmatch(readFile(t, filepath.Join("..", "..", containerfile)), -1) {
			copied = append(copied, match[1])
		}

		if !slices.Equal(copied, inContext) {
			t.Errorf("%s: %s copies %v, release.sh puts %v in its context", name, containerfile, copied, inContext)
		}

		for _, binary := range inContext {
			if !slices.Contains(binaries, binary) {
				t.Errorf("%s needs %s, which release.sh does not build", name, binary)
			}
		}
	}
}

// The digests verify and promote act on come from the images step's output; a set
// missing an image or holding anything but a sha256 digest is refused before git runs.
func TestReleaseRefusesImagesWithoutADigestForEveryImage(t *testing.T) {
	t.Parallel()

	good := "sha256:" + strings.Repeat("0a", 32)
	withFirst := func(digest string) string {
		return `{"g0efilter":{"digest":` + digest + `},"g0efilter-controller":{"digest":"` + good + `"}}`
	}

	for name, images := range map[string]string{
		"not JSON":          "g0efilter=" + good,
		"a list":            `["` + good + `"]`,
		"a missing image":   `{"g0efilter":{"digest":"` + good + `"}}`,
		"a short digest":    withFirst(`"sha256:0a"`),
		"a digest by tag":   withFirst(`"v1.2.3"`),
		"a number":          withFirst(`1`),
		"an uppercase hash": withFirst(`"sha256:` + strings.Repeat("0A", 32) + `"`),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, nil, "scripts/release.sh", "promote", "v999.999.999", images)
			if code != 1 || !strings.Contains(out, "IMAGES holds no sha256 digest") {
				t.Errorf("exit %d, output %q; want the digests refused", code, out)
			}
		})
	}

	// A complete set passes, and the run stops only at the missing tag.
	complete := withFirst(`"` + good + `"`)

	out, code := runScript(t, nil, "scripts/release.sh", "verify", "v999.999.999", complete)
	if code != 1 || !strings.Contains(out, "there is no tag v999.999.999") {
		t.Errorf("exit %d, output %q; want the digests accepted and the missing tag refused", code, out)
	}
}

type releaseJob struct {
	Uses  string    `yaml:"uses"`
	Needs needsList `yaml:"needs"`
	Steps []struct {
		Run string `yaml:"run"`
	} `yaml:"steps"`
}

func releaseJobs(t *testing.T, name string) map[string]releaseJob {
	t.Helper()

	var parsed struct {
		Jobs map[string]releaseJob `yaml:"jobs"`
	}

	err := yaml.Unmarshal([]byte(readFile(t, filepath.Join("..", "..", ".github", "workflows", name))), &parsed)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}

	return parsed.Jobs
}

// releaseSteps maps each release.sh step to the jobs, and their step indexes, that run it.
func releaseSteps(jobs map[string]releaseJob) map[string]map[string]int {
	found := map[string]map[string]int{}

	for id, job := range jobs {
		for i, step := range job.Steps {
			action, ok := strings.CutPrefix(step.Run, "scripts/release.sh ")
			if !ok {
				continue
			}

			action, _, _ = strings.Cut(action, " ")
			if found[action] == nil {
				found[action] = map[string]int{}
			}

			found[action][id] = i
		}
	}

	return found
}

// Users follow the published release, vMAJOR and latest, so those move in one job,
// after verify, and only once every job that builds, signs or uploads has passed.
func TestReleasePublishesOnlyOnceEverythingElseHasPassed(t *testing.T) {
	t.Parallel()

	jobs := releaseJobs(t, "release-build.yaml")
	steps := releaseSteps(jobs)

	if len(steps["publish"]) != 1 {
		t.Fatalf("release.sh publish runs in jobs %v, want exactly one", steps["publish"])
	}

	var publisher string
	for id := range steps["publish"] {
		publisher = id
	}

	last := -1

	for _, action := range []string{"verify", "publish", "promote"} {
		at, ok := steps[action][publisher]
		if !ok || len(steps[action]) != 1 || at <= last {
			t.Errorf("release.sh %s runs in %v, want once in %s, after the steps before it", action, steps[action], publisher)
		}

		last = at
	}

	for _, id := range notAwaited(jobs, publisher) {
		t.Errorf("the %s job does not need %s, so it could publish before %s passes", publisher, id, id)
	}
}

// notAwaited lists the jobs that neither job needs nor wait for it themselves.
func notAwaited(jobs map[string]releaseJob, job string) []string {
	var missing []string

	for id := range jobs {
		if id != job && !slices.Contains(jobs[id].Needs, job) && !slices.Contains(jobs[job].Needs, id) {
			missing = append(missing, id)
		}
	}

	return missing
}

// releaseCheckout is a git checkout of release.sh with v1.2.3 tagged at HEAD and one
// chart, so verify runs as it would on the release's commit.
func releaseCheckout(t *testing.T) string {
	t.Helper()

	root := t.TempDir()
	for name, content := range map[string]string{
		"scripts/release.sh":          readFile(t, filepath.Join("..", "..", "scripts", "release.sh")),
		"deploy/helm/demo/Chart.yaml": "name: demo\nversion: 1.0.0\n",
	} {
		writeTreeFile(t, filepath.Join(root, name), content)
	}

	gitIn(t, root, "init", "-q")
	gitIn(t, root, "add", "-A")
	gitIn(t, root, "commit", "-qm", "release")
	gitIn(t, root, "tag", "v1.2.3")

	return root
}

// gitIn runs git in root, a test's own repository, with no user or system config, and
// returns what it printed.
func gitIn(t *testing.T, root string, args ...string) string {
	t.Helper()

	//nolint:gosec // git with test-chosen arguments
	cmd := exec.CommandContext(t.Context(), "git", append([]string{
		"-c", "user.name=test", "-c", "user.email=test@example.test",
		"-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false",
	}, args...)...)
	cmd.Dir = root
	cmd.Env = []string{"HOME=" + root, "GIT_CONFIG_NOSYSTEM=1", "PATH=/usr/bin:/bin"}

	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}

	return strings.TrimSpace(string(out))
}

func writeTreeFile(t *testing.T, path, content string) {
	t.Helper()

	err := os.MkdirAll(filepath.Dir(path), 0o750)
	if err == nil {
		err = os.WriteFile(path, []byte(content), 0o600)
	}

	if err != nil {
		t.Fatal(err)
	}
}

// releaseSBOMs are the SPDX documents the release's images carry, keyed by the asset
// that holds each.
func releaseSBOMs() map[string]string {
	docs := map[string]string{}

	for _, image := range []string{"g0efilter", "g0efilter-controller"} {
		for _, arch := range []string{"amd64", "arm64"} {
			docs[image+"_linux_"+arch+".spdx.json"] = `{"spdxVersion":"SPDX-2.3","name":"` + image + ` ` + arch + `"}`
		}
	}

	return docs
}

// releaseAssets writes a draft's assets, each attached VEX document given by image.
func releaseAssets(t *testing.T, vex map[string]string) string {
	t.Helper()

	dir := t.TempDir()
	files := map[string]string{
		"g0efilter_1.2.3_linux_amd64.tar.gz": "amd64", "g0efilter_1.2.3_linux_arm64.tar.gz": "arm64",
		"checksums.txt.sigstore": "{}", "demo-1.0.0.tgz": "chart",
		"archives.intoto.jsonl": "{}", "charts.intoto.jsonl": "{}",
	}
	maps.Copy(files, releaseSBOMs())

	var sums strings.Builder

	for _, archive := range []string{"g0efilter_1.2.3_linux_amd64.tar.gz", "g0efilter_1.2.3_linux_arm64.tar.gz"} {
		fmt.Fprintf(&sums, "%x  %s\n", sha256.Sum256([]byte(files[archive])), archive)
	}

	files["checksums.txt"] = sums.String()
	for image, document := range vex {
		files[image+".openvex.json"] = document
	}

	for name, content := range files {
		writeTreeFile(t, filepath.Join(dir, name), content)
	}

	return dir
}

// releaseDocker stubs docker for buildx imagetools inspect, answering each image's SBOM
// for the platform its --format names from sboms, keyed as releaseSBOMs keys them.
func releaseDocker(t *testing.T, bin string, sboms map[string]string) {
	t.Helper()

	dir := t.TempDir()
	for name, doc := range sboms {
		writeTreeFile(t, filepath.Join(dir, name), doc)
	}

	writeTreeFile(t, filepath.Join(bin, "docker"), `#!/usr/bin/env bash
[ "$1 $2 $3 $5" = "buildx imagetools inspect --format" ] || exit 1
name="${4##*/}"
[[ "$6" =~ \"linux/([a-z0-9]+)\" ]] || exit 1
cat `+dir+`/"${name%%@*}_linux_${BASH_REMATCH[1]}.spdx.json" 2> /dev/null || echo null
`)

	err := os.Chmod(filepath.Join(bin, "docker"), 0o700) //nolint:gosec // an executable test stub
	if err != nil {
		t.Fatal(err)
	}
}

// releaseVerifyStubs stubs gh, cosign and docker for a draft of assets whose images carry
// signed's OpenVEX and releaseSBOMs; gh refuses a bundle whose path holds refuse, if set.
func releaseVerifyStubs(t *testing.T, assets string, signed map[string][]string, refuse string) (string, string) {
	t.Helper()

	bin, attestations := t.TempDir(), t.TempDir()
	ghLog := filepath.Join(t.TempDir(), "gh")

	releaseDocker(t, bin, releaseSBOMs())

	for image, predicates := range signed {
		var entries []string
		for _, predicate := range predicates {
			entries = append(entries, `{"verificationResult":{"statement":{"predicate":`+predicate+`}}}`)
		}

		writeTreeFile(t, filepath.Join(attestations, image+".json"), "["+strings.Join(entries, ",")+"]")
	}

	gh := `#!/usr/bin/env bash
printf '%s\n' "$*" >> ` + ghLog + `
case "$1 $2" in
  "api --paginate") echo true ;;
  "release download")
    prev=""
    for arg; do [ "$prev" = --dir ] && dir="$arg"; prev="$arg"; done
    mkdir -p "$dir" && cp ` + assets + `/* "$dir"/ ;;
  "attestation verify")
    [ -z "` + refuse + `" ] || [[ "$*" != *"--bundle "*"` + refuse + `"* ]] || exit 1
    case "$3" in
      oci://*) name="${3##*/}"; cat ` + attestations + `/"${name%%@*}".json ;;
    esac ;;
  "release upload") ;;
  *) exit 1 ;;
esac
`
	writeTreeFile(t, filepath.Join(bin, "gh"), gh)
	writeTreeFile(t, filepath.Join(bin, "cosign"), "#!/usr/bin/env bash\nexit 0\n")

	for _, stub := range []string{"gh", "cosign"} {
		err := os.Chmod(filepath.Join(bin, stub), 0o700) //nolint:gosec // an executable test stub
		if err != nil {
			t.Fatal(err)
		}
	}

	return bin, ghLog
}

// runRelease runs release.sh with args from root, a releaseCheckout, its tools from bin.
func runRelease(t *testing.T, bin, root string, args ...string) ([]byte, error) {
	t.Helper()

	return runReleaseWith(t, bin, root, nil, args...)
}

// runReleaseWith is runRelease with env added to the script's environment.
func runReleaseWith(t *testing.T, bin, root string, env []string, args ...string) ([]byte, error) {
	t.Helper()

	//nolint:gosec // the copied release script with test-chosen arguments
	cmd := exec.CommandContext(t.Context(), "bash", append([]string{filepath.Join(root, "scripts", "release.sh")},
		args...)...)
	cmd.Env = append([]string{
		"PATH=" + bin + ":" + filepath.Dir(requireJQ(t)) + ":/usr/bin:/bin", "HOME=" + root,
		"GIT_CONFIG_NOSYSTEM=1", "GITHUB_REPOSITORY=example/app", "TMPDIR=" + t.TempDir(),
	}, env...)

	return cmd.CombinedOutput() //nolint:wrapcheck // the test reads the exit as it is
}

// runReleaseVerify runs verify from a fresh checkout of release.sh, its tools from bin.
func runReleaseVerify(t *testing.T, bin, images string) ([]byte, error) {
	t.Helper()

	return runRelease(t, bin, releaseCheckout(t), "verify", "v1.2.3", images)
}

// checkVEXVerified checks verify asked gh for the agent's VEX from this release alone.
func checkVEXVerified(t *testing.T, calls, digest string) {
	t.Helper()

	for _, want := range []string{
		"attestation verify oci://ghcr.io/g0lab/g0efilter@" + digest + " --repo example/app",
		"--source-ref refs/tags/v1.2.3 --signer-workflow example/app/.github/workflows/release-build.yaml",
		"--predicate-type https://openvex.dev/ns/v0.2.0",
	} {
		if !strings.Contains(calls, want) {
			t.Errorf("gh calls lack %q:\n%s", want, calls)
		}
	}
}

// SECURITY: a scan applies the attached VEX document, so verify passes a release only
// when each is one this release's workflow signed for that image's digest.
func TestReleaseVerifyRequiresEachAttachedVEXDocumentToBeOneTheReleaseSigned(t *testing.T) {
	t.Parallel()

	const (
		signed  = `{"@context":"https://openvex.dev/ns/v0.2.0","statements":[{"status":"not_affected"}]}`
		reorder = `{"statements":[{"status":"not_affected"}],"@context":"https://openvex.dev/ns/v0.2.0"}`
		earlier = `{"@context":"https://openvex.dev/ns/v0.2.0","statements":[]}`
	)

	digest := "sha256:" + strings.Repeat("0a", 32)
	images := `{"g0efilter":{"digest":"` + digest + `"},"g0efilter-controller":{"digest":"` + digest + `"}}`

	tests := []struct {
		name     string
		attached string
		signed   []string
		want     string // in the output; a refusal unless it starts "pass"
	}{
		{"the attached document is the signed one, its keys in another order", reorder, []string{signed}, "pass"},
		{"a rerun signed two documents and the attached one is among them", signed, []string{earlier, signed}, "pass"},
		{
			"the attached document is not one the release signed", signed,
			[]string{earlier},
			"g0efilter.openvex.json is not the OpenVEX document this release signed for g0efilter@" + digest,
		},
		{"the image has no VEX attestation", signed, nil, "g0efilter@" + digest + " has no OpenVEX attestation"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			assets := releaseAssets(t, map[string]string{"g0efilter": tc.attached, "g0efilter-controller": signed})
			attestations := map[string][]string{"g0efilter-controller": {signed}}

			if tc.signed != nil {
				attestations["g0efilter"] = tc.signed
			}

			bin, ghLog := releaseVerifyStubs(t, assets, attestations, "")
			out, err := runReleaseVerify(t, bin, images)

			if tc.want == "pass" {
				if err != nil {
					t.Fatalf("verify refused: %v\n%s", err, out)
				}

				checkVEXVerified(t, readFile(t, ghLog), digest)

				return
			}

			if err == nil || !bytes.Contains(out, []byte("::error::release: "+tc.want)) {
				t.Errorf("verify = %v; want a refusal saying %q:\n%s", err, tc.want, out)
			}
		})
	}
}

// releaseDigests is an images step output naming one digest for every image.
func releaseDigests() (string, string) {
	digest := "sha256:" + strings.Repeat("0a", 32)

	return digest, `{"g0efilter":{"digest":"` + digest + `"},"g0efilter-controller":{"digest":"` + digest + `"}}`
}

// releaseVEXSigned attaches and signs one VEX document for every image.
func releaseVEXSigned(t *testing.T) (string, map[string][]string) {
	t.Helper()

	const vex = `{"statements":[]}`

	return releaseAssets(t, map[string]string{"g0efilter": vex, "g0efilter-controller": vex}),
		map[string][]string{"g0efilter": {vex}, "g0efilter-controller": {vex}}
}

// SECURITY: users read the attached SBOMs to judge what the images hold, so each must be
// the document the signed image carries for its platform.
func TestReleaseVerifyRequiresEachAttachedSBOMToBeTheOneItsImageCarries(t *testing.T) {
	t.Parallel()

	digest, images := releaseDigests()
	asset := "g0efilter_linux_arm64.spdx.json"

	for name, tc := range map[string]struct {
		carried *string
		want    string // in the output; a refusal unless it is "pass"
	}{
		"the same document, its keys in another order": {
			new(`{"name":"g0efilter arm64","spdxVersion":"SPDX-2.3"}`), "pass",
		},
		"another document": {
			new(`{"spdxVersion":"SPDX-2.3","name":"something else"}`),
			asset + " is not the SBOM g0efilter@" + digest + " carries for linux/arm64",
		},
		"no SBOM on the image": {nil, "g0efilter@" + digest + " carries no SBOM for linux/arm64"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			assets, signed := releaseVEXSigned(t)
			bin, _ := releaseVerifyStubs(t, assets, signed, "")

			carried := releaseSBOMs()
			if tc.carried == nil {
				delete(carried, asset)
			} else {
				carried[asset] = *tc.carried
			}

			releaseDocker(t, bin, carried)

			out, err := runReleaseVerify(t, bin, images)
			if tc.want == "pass" {
				if err != nil {
					t.Fatalf("verify refused: %v\n%s", err, out)
				}

				return
			}

			if err == nil || !bytes.Contains(out, []byte("::error::release: "+tc.want)) {
				t.Errorf("verify = %v; want a refusal saying %q:\n%s", err, tc.want, out)
			}
		})
	}
}

// SECURITY: someone verifying offline trusts the attached bundles, so each must verify
// as this release's provenance for every asset it covers.
func TestReleaseVerifyRequiresEachAttachedProvenanceToVerifyForWhatItCovers(t *testing.T) {
	t.Parallel()

	_, images := releaseDigests()

	t.Run("every bundle verifies for its assets", func(t *testing.T) {
		t.Parallel()

		assets, signed := releaseVEXSigned(t)
		bin, ghLog := releaseVerifyStubs(t, assets, signed, "")

		out, err := runReleaseVerify(t, bin, images)
		if err != nil {
			t.Fatalf("verify refused: %v\n%s", err, out)
		}

		calls := readFile(t, ghLog)
		for _, want := range []string{
			"g0efilter_1.2.3_linux_amd64.tar.gz --bundle", "g0efilter_1.2.3_linux_arm64.tar.gz --bundle",
			"demo-1.0.0.tgz --bundle",
			"archives.intoto.jsonl --repo example/app --source-ref refs/tags/v1.2.3 " +
				"--signer-workflow example/app/.github/workflows/release-build.yaml",
			"charts.intoto.jsonl --repo example/app",
		} {
			if !strings.Contains(calls, want) {
				t.Errorf("gh calls lack %q:\n%s", want, calls)
			}
		}
	})

	t.Run("a bundle that does not verify", func(t *testing.T) {
		t.Parallel()

		assets, signed := releaseVEXSigned(t)
		bin, _ := releaseVerifyStubs(t, assets, signed, "charts.intoto.jsonl")

		out, err := runReleaseVerify(t, bin, images)
		want := "::error::release: charts.intoto.jsonl holds no provenance from this release for demo-1.0.0.tgz"

		if err == nil || !bytes.Contains(out, []byte(want)) {
			t.Errorf("verify = %v; want a refusal saying %q:\n%s", err, want, out)
		}
	})
}

// The provenance step attaches what actions/attest wrote as one compact line, the JSON
// lines gh attestation verify --bundle reads, and refuses anything but a Sigstore bundle.
func TestReleaseAttachesAnAttestationBundleAsOneLine(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct {
		bundle string
		want   string // the attached line, or a refusal
	}{
		"a Sigstore bundle": {
			"{\n  \"mediaType\": \"application/vnd.dev.sigstore.bundle.v0.3+json\",\n  \"dsseEnvelope\": {}\n}\n",
			`{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","dsseEnvelope":{}}`,
		},
		"another document": {`{"statements":[]}`, "is not a Sigstore bundle"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			root := releaseCheckout(t)
			bundle := filepath.Join(t.TempDir(), "bundle.json")
			writeTreeFile(t, bundle, tc.bundle)

			bin, ghLog := releaseVerifyStubs(t, t.TempDir(), nil, "")

			out, err := runRelease(t, bin, root, "provenance", "v1.2.3", "charts", bundle)
			if strings.HasPrefix(tc.want, "{") {
				attached := filepath.Join(root, "dist", "charts.intoto.jsonl")
				if err != nil || readFile(t, attached) != tc.want+"\n" ||
					!strings.Contains(readFile(t, ghLog), "release upload v1.2.3 "+attached+" --clobber") {
					t.Errorf("provenance = %v, attached %q; want %q uploaded:\n%s", err, readFile(t, attached), tc.want, out)
				}

				return
			}

			if err == nil || !bytes.Contains(out, []byte(tc.want)) || exists(ghLog) {
				t.Errorf("provenance = %v; want a refusal saying %q before any upload:\n%s", err, tc.want, out)
			}
		})
	}
}

// The sboms step attaches the SPDX document each image carries at the digest buildx
// pushed, per platform, and refuses an image that carries none.
func TestReleaseAttachesTheSBOMEachImageCarries(t *testing.T) {
	t.Parallel()

	_, images := releaseDigests()

	t.Run("every image carries one", func(t *testing.T) {
		t.Parallel()

		root := releaseCheckout(t)
		bin, ghLog := releaseVerifyStubs(t, t.TempDir(), nil, "")

		out, err := runRelease(t, bin, root, "sboms", "v1.2.3", images)
		if err != nil {
			t.Fatalf("sboms refused: %v\n%s", err, out)
		}

		upload := readFile(t, ghLog)
		for asset, doc := range releaseSBOMs() {
			got := readFile(t, filepath.Join(root, "dist", asset))
			if strings.Join(strings.Fields(got), "") != strings.Join(strings.Fields(doc), "") {
				t.Errorf("%s = %s, want %s", asset, got, doc)
			}

			if !strings.Contains(upload, filepath.Join(root, "dist", asset)) {
				t.Errorf("%s was not uploaded:\n%s", asset, upload)
			}
		}
	})

	t.Run("an image without one", func(t *testing.T) {
		t.Parallel()

		bin, _ := releaseVerifyStubs(t, t.TempDir(), nil, "")
		carried := releaseSBOMs()
		delete(carried, "g0efilter-controller_linux_amd64.spdx.json")
		releaseDocker(t, bin, carried)

		out, err := runRelease(t, bin, releaseCheckout(t), "sboms", "v1.2.3", images)
		if err == nil || !bytes.Contains(out, []byte("g0efilter-controller@sha256:")) ||
			!bytes.Contains(out, []byte("carries no SBOM for linux/amd64")) {
			t.Errorf("sboms = %v; want a refusal naming the image without one:\n%s", err, out)
		}
	})
}

const releaseSBOMGenerator = "SBOM_GENERATOR=docker.io/docker/buildkit-syft-scanner:1.13.0@sha256:" +
	"a190379321cf51fba8c284a1834555b55e7bf58d577d574db23370461defc430"

// releaseBuildStubs stubs gh to report the release as state, and docker, cosign and go
// to record any call in the returned file, so a test sees whether a build began.
func releaseBuildStubs(t *testing.T, state string) (string, string) {
	t.Helper()

	bin := t.TempDir()
	calls := filepath.Join(t.TempDir(), "calls")

	stubs := map[string]string{
		"gh": `[ "$1 $2" = "api --paginate" ] && echo ` + state + ` && exit 0
exit 1`,
	}
	for _, tool := range []string{"docker", "cosign", "go"} {
		stubs[tool] = `echo "` + tool + ` $*" >> ` + calls
	}

	for name, body := range stubs {
		writeTreeFile(t, filepath.Join(bin, name), "#!/usr/bin/env bash\n"+body+"\n")

		err := os.Chmod(filepath.Join(bin, name), 0o700) //nolint:gosec // an executable test stub
		if err != nil {
			t.Fatal(err)
		}
	}

	return bin, calls
}

// SECURITY: a published release's attached evidence describes the digests it shipped,
// so a rerun must refuse before it builds, signs or pushes over vX.Y.Z.
func TestReleaseBuildsRefuseAReleaseAlreadyPublished(t *testing.T) {
	t.Parallel()

	for _, step := range []string{"artifacts", "images"} {
		t.Run(step, func(t *testing.T) {
			t.Parallel()

			bin, calls := releaseBuildStubs(t, "false")

			out, err := runReleaseWith(t, bin, releaseCheckout(t), []string{releaseSBOMGenerator}, step, "v1.2.3")
			if err == nil || !bytes.Contains(out, []byte("::error::release: v1.2.3 is already published")) {
				t.Errorf("%s = %v; want a refusal of the published release:\n%s", step, err, out)
			}

			if exists(calls) {
				t.Errorf("%s ran %s before refusing", step, readFile(t, calls))
			}
		})
	}

	t.Run("a draft is refreshed, so the build goes on", func(t *testing.T) {
		t.Parallel()

		bin, _ := releaseBuildStubs(t, "true")

		// The checkout holds no Containerfile, so reaching for one shows the build began.
		out, _ := runReleaseWith(t, bin, releaseCheckout(t), []string{releaseSBOMGenerator}, "images", "v1.2.3")
		if bytes.Contains(out, []byte("already published")) || !bytes.Contains(out, []byte("agent/Containerfile")) {
			t.Errorf("images refused a draft or never began its build:\n%s", out)
		}
	})
}

// The attached SBOMs are release evidence, so the generator BuildKit runs must be pinned.
func TestReleaseImagesRefuseAnUnpinnedSBOMGenerator(t *testing.T) {
	t.Parallel()

	for name, env := range map[string][]string{
		"unset":          nil,
		"a tag only":     {"SBOM_GENERATOR=docker.io/docker/buildkit-syft-scanner:stable-1"},
		"a short digest": {"SBOM_GENERATOR=docker.io/docker/buildkit-syft-scanner:1.13.0@sha256:a1903793"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			bin, calls := releaseBuildStubs(t, "true")

			out, err := runReleaseWith(t, bin, releaseCheckout(t), env, "images", "v1.2.3")
			if err == nil || !bytes.Contains(out, []byte("is not pinned as image:tag@sha256:digest")) {
				t.Errorf("images = %v; want the generator refused:\n%s", err, out)
			}

			if exists(calls) {
				t.Errorf("images ran %s before refusing", readFile(t, calls))
			}
		})
	}
}

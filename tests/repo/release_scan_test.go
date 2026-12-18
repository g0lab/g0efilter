package repo_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const releaseScan = ".github/scripts/release-scan.sh"

const scanArchive = "g0efilter_1.2.3_linux_amd64.tar.gz"

type archiveEntry struct {
	name string
	mode int64
}

// releaseFiles is a release archive's usual content: binaries beside documents.
func releaseFiles() []archiveEntry {
	return []archiveEntry{
		{"g0efilter", 0o755},
		{"g0efilter-controller", 0o755},
		{"g0efilter-grants", 0o755},
		{"LICENSE", 0o644},
		{"README.md", 0o644},
	}
}

func tarGz(t *testing.T, entries []archiveEntry) []byte {
	t.Helper()

	var buf bytes.Buffer

	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	for _, entry := range entries {
		body := []byte("made-up " + entry.name)

		err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg, Name: entry.name, Mode: entry.mode, Size: int64(len(body)),
		})
		if err != nil {
			t.Fatal(err)
		}

		_, err = tw.Write(body)
		if err != nil {
			t.Fatal(err)
		}
	}

	err := tw.Close()
	if err != nil {
		t.Fatal(err)
	}

	err = gz.Close()
	if err != nil {
		t.Fatal(err)
	}

	return buf.Bytes()
}

func checksumLine(name string, data []byte) string {
	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:]) + "  " + name + "\n"
}

// publishedAssets writes what gh would download, each name mapped to its content.
func publishedAssets(t *testing.T, assets map[string][]byte) string {
	t.Helper()

	dir := t.TempDir()

	for name, data := range assets {
		err := os.WriteFile(filepath.Join(dir, name), data, 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

// releaseScanStubs serves assets to gh release download for example/app only, and has go
// record each command, failing it when it ends in failOn.
func releaseScanStubs(t *testing.T, assets, failOn string) (map[string]string, string) {
	t.Helper()

	calls := filepath.Join(t.TempDir(), "calls")
	gh := `[ "$1 $2" = "release download" ] || exit 99
case " $* " in *" --repo example/app "*) ;; *) exit 98 ;; esac
while [ "$#" -gt 0 ]; do [ "$1" = --dir ] && dir="$2"; shift; done
cp '` + assets + `'/* "$dir"/`
	goStub := `printf '%s\n' "$*" >> '` + calls + `'`

	if failOn != "" {
		goStub += "\n" + `case "$*" in *'` + failOn + `') exit 1 ;; esac`
	}

	return map[string]string{"gh": gh, "go": goStub}, calls
}

// scannedBinaries is the base name of each binary go ran govulncheck on, in order.
func scannedBinaries(t *testing.T, calls string) []string {
	t.Helper()

	content, err := os.ReadFile(calls) //nolint:gosec // the test's own capture file
	if os.IsNotExist(err) {
		return nil
	}

	if err != nil {
		t.Fatal(err)
	}

	var scanned []string

	for line := range strings.Lines(string(content)) {
		fields := strings.Fields(line)
		if len(fields) != 4 || fields[0] != "run" || !strings.HasPrefix(fields[1], "golang.org/x/vuln/cmd/govulncheck@") ||
			fields[2] != "-mode=binary" {
			t.Fatalf("go ran %q, not govulncheck on a binary", line)
		}

		scanned = append(scanned, filepath.Base(fields[3]))
	}

	return scanned
}

func runReleaseScan(t *testing.T, stubs map[string]string, env ...string) (string, int) {
	t.Helper()

	return runScript(t, scanEnv(t, stubs, env...), releaseScan, filepath.Join(t.TempDir(), "scan"))
}

// A list of binaries to scan would drift from what a release ships, so every executable is.
func TestReleaseScanRunsGovulncheckOnEveryExecutableInTheLatestArchive(t *testing.T) {
	t.Parallel()

	archive := tarGz(t, releaseFiles())
	checksums := checksumLine("g0efilter_1.2.3_linux_arm64.tar.gz", []byte("other")) + checksumLine(scanArchive, archive)
	assets := publishedAssets(t, map[string][]byte{scanArchive: archive, "checksums.txt": []byte(checksums)})
	stubs, calls := releaseScanStubs(t, assets, "")

	out, code := runReleaseScan(t, stubs, "GITHUB_REPOSITORY=example/app")
	if code != 0 {
		t.Fatalf("exit %d, output %q; want a pass", code, out)
	}

	got := strings.Join(scannedBinaries(t, calls), " ")
	if want := "g0efilter g0efilter-controller g0efilter-grants"; got != want {
		t.Errorf("scanned %q, want %q", got, want)
	}
}

func TestReleaseScanFailsNamingTheBinaryGovulncheckFailedOnAfterScanningEvery(t *testing.T) {
	t.Parallel()

	archive := tarGz(t, releaseFiles())
	assets := publishedAssets(t, map[string][]byte{
		scanArchive: archive, "checksums.txt": []byte(checksumLine(scanArchive, archive)),
	})
	stubs, calls := releaseScanStubs(t, assets, "/g0efilter-controller")

	out, code := runReleaseScan(t, stubs, "GITHUB_REPOSITORY=example/app")
	if code != 1 || !strings.Contains(out, "::error::release-scan: govulncheck failed on g0efilter-controller in") {
		t.Errorf("exit %d, output %q; want exit 1 naming g0efilter-controller", code, out)
	}

	if got := len(scannedBinaries(t, calls)); got != 3 {
		t.Errorf("scanned %d binaries, want all 3", got)
	}
}

// Each is refused before govulncheck runs on anything.
func TestReleaseScanRefusesAnArchiveItCannotTrust(t *testing.T) {
	t.Parallel()

	archive := tarGz(t, releaseFiles())
	listed := []byte(checksumLine(scanArchive, archive))

	for name, tc := range map[string]struct {
		assets map[string][]byte
		want   string
	}{
		"an archive unlike its checksum": {
			map[string][]byte{scanArchive: archive, "checksums.txt": []byte(checksumLine(scanArchive, []byte("tampered")))},
			"does not match checksums.txt",
		},
		"an archive checksums.txt does not list": {
			map[string][]byte{scanArchive: archive, "checksums.txt": []byte(checksumLine("other.tar.gz", archive))},
			"checksums.txt does not list " + scanArchive,
		},
		"no checksums.txt":       {map[string][]byte{scanArchive: archive}, "has no checksums.txt"},
		"no linux/amd64 archive": {map[string][]byte{"checksums.txt": listed}, "has no single linux/amd64 archive"},
		"an archive of no program": {
			func() map[string][]byte {
				docs := tarGz(t, []archiveEntry{{"README.md", 0o644}})

				return map[string][]byte{scanArchive: docs, "checksums.txt": []byte(checksumLine(scanArchive, docs))}
			}(),
			"holds no executable to scan",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			stubs, calls := releaseScanStubs(t, publishedAssets(t, tc.assets), "")

			out, code := runReleaseScan(t, stubs, "GITHUB_REPOSITORY=example/app")
			if code != 1 || !strings.Contains(out, "::error::release-scan: ") || !strings.Contains(out, tc.want) {
				t.Errorf("exit %d, output %q; want exit 1 with an ::error:: saying %q", code, out, tc.want)
			}

			if scanned := scannedBinaries(t, calls); len(scanned) != 0 {
				t.Errorf("scanned %q before refusing", scanned)
			}
		})
	}
}

// A download is no finding, so failing to get one warns, retried within a bound.
func TestReleaseScanWarnsWithoutFailingWhenTheReleaseCannotBeDownloaded(t *testing.T) {
	t.Parallel()

	attempts := filepath.Join(t.TempDir(), "attempts")
	stubs := map[string]string{"gh": `echo attempt >> '` + attempts + `'; exit 1`}

	want := "::warning::release-scan: could not download the latest release of example/app"

	out, code := runReleaseScan(t, stubs, "GITHUB_REPOSITORY=example/app")
	if code != 0 || !strings.Contains(out, want) {
		t.Errorf("exit %d, output %q; want exit 0 with %q", code, out, want)
	}

	content, err := os.ReadFile(attempts) //nolint:gosec // the test's own capture file
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.Count(string(content), "attempt"); got != 3 {
		t.Errorf("gh ran %d times, want 3", got)
	}
}

// Each refusal comes before any download, so these run offline.
func TestReleaseScanRefusesWhatItCannotRunOn(t *testing.T) {
	t.Parallel()

	repo := []string{"GITHUB_REPOSITORY=example/app"}
	used := t.TempDir()
	fresh := filepath.Join(used, "scan")

	for name, tc := range map[string]struct {
		env  []string
		args []string
	}{
		"no directory":       {repo, nil},
		"two directories":    {repo, []string{fresh, fresh}},
		"a directory in use": {repo, []string{used}},
		"no repository":      {nil, []string{fresh}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			out, code := runScript(t, scanEnv(t, nil, tc.env...), releaseScan, tc.args...)
			if code != 1 || !strings.Contains(out, "::error::release-scan:") {
				t.Errorf("exit %d, output %q; want exit 1 with an ::error::", code, out)
			}
		})
	}
}

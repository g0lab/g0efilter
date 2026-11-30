//nolint:testpackage // sets small limits on the unexported rotating writer
package logging

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeAll(t *testing.T, r *rotatingFile, lines ...string) {
	t.Helper()

	for _, line := range lines {
		_, err := r.Write([]byte(line))
		if err != nil {
			t.Fatalf("write %q: %v", line, err)
		}
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()

	data, err := os.ReadFile(path) //nolint:gosec // test-created path
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}

	return string(data)
}

func TestRotatingFileKeepsNewestBackups(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "logs", "agent.log")
	r := &rotatingFile{path: path, maxBytes: 10, maxBackups: 2}

	t.Cleanup(func() { _ = r.Close() })

	writeAll(t, r, "aaaaaaaa\n", "bbbbbbbb\n", "cccccccc\n", "dddddddd\n")

	for file, want := range map[string]string{
		path:        "dddddddd\n",
		path + ".1": "cccccccc\n",
		path + ".2": "bbbbbbbb\n",
	} {
		if got := readFile(t, file); got != want {
			t.Errorf("%s = %q, want %q", filepath.Base(file), got, want)
		}
	}

	_, err := os.Stat(path + ".3")
	if !os.IsNotExist(err) {
		t.Errorf("a third backup exists beyond maxBackups: %v", err)
	}
}

func TestRotatingFileAppendsAcrossReopen(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "agent.log")

	first := &rotatingFile{path: path, maxBytes: 100, maxBackups: 1}
	writeAll(t, first, "one\n")
	_ = first.Close()

	second := &rotatingFile{path: path, maxBytes: 100, maxBackups: 1}
	writeAll(t, second, "two\n")
	_ = second.Close()

	if got := readFile(t, path); got != "one\ntwo\n" {
		t.Fatalf("reopened file = %q, want both lines", got)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("log file mode = %o, want 600", mode)
	}
}

// A device such as /dev/stdout has no size to rotate on and cannot be renamed.
func TestRotatingFileNeverRotatesNonRegularFiles(t *testing.T) {
	t.Parallel()

	r := &rotatingFile{path: os.DevNull, maxBytes: 1, maxBackups: 1}

	t.Cleanup(func() { _ = r.Close() })

	writeAll(t, r, strings.Repeat("x", 64), strings.Repeat("y", 64))

	_, err := os.Stat(os.DevNull + ".1")
	if !os.IsNotExist(err) {
		t.Fatalf("rotation renamed a device: %v", err)
	}
}

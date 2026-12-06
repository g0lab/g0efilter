//nolint:testpackage // exercises the unexported cgroup reader
package g0efilter

import (
	"io/fs"
	"testing"
)

func files(contents map[string]string) func(string) ([]byte, error) {
	return func(path string) ([]byte, error) {
		value, ok := contents[path]
		if !ok {
			return nil, fs.ErrNotExist
		}

		return []byte(value), nil
	}
}

// The soft limit follows the container's own: cgroup v2 first, then v1, and nothing
// where the container has no limit, so the agent never caps itself without cause.
func TestTheMemoryLimitIsReadFromTheContainersCgroup(t *testing.T) {
	t.Parallel()

	v2, v1 := cgroupMemoryFiles[0], cgroupMemoryFiles[1]

	for name, tc := range map[string]struct {
		files map[string]string
		want  int64
		ok    bool
	}{
		"a cgroup v2 limit":    {map[string]string{v2: "67108864\n"}, 64 << 20, true},
		"no cgroup v2 limit":   {map[string]string{v2: "max\n"}, 0, false},
		"a cgroup v1 limit":    {map[string]string{v1: "33554432"}, 32 << 20, true},
		"no cgroup v1 limit":   {map[string]string{v1: "9223372036854771712"}, 0, false},
		"no cgroup files":      {map[string]string{}, 0, false},
		"an unreadable number": {map[string]string{v2: "lots"}, 0, false},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			got, ok := cgroupMemoryLimit(files(tc.files))
			if got != tc.want || ok != tc.ok {
				t.Errorf("cgroupMemoryLimit() = %d, %v; want %d, %v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

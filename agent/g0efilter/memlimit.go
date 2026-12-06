package g0efilter

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
)

// cgroupMemoryFiles hold the container's memory limit under cgroup v2, then v1.
//
//nolint:gochecknoglobals // read-only list of kernel paths
var cgroupMemoryFiles = []string{"/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"}

const (
	// unlimitedMemory is above any real limit; cgroup v1 reports "none" as a value near 2^63.
	unlimitedMemory = 1 << 62
	// softLimitQuarters leaves a quarter of the limit for memory Go does not count,
	// such as the socket buffers of every proxied connection.
	softLimitQuarters = 3
)

// cgroupMemoryLimit is the first limit readFile finds, in bytes, and false when the
// container has none.
func cgroupMemoryLimit(readFile func(string) ([]byte, error)) (int64, bool) {
	for _, path := range cgroupMemoryFiles {
		data, err := readFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}

		if err != nil {
			return 0, false
		}

		limit, err := strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
		if err != nil || limit <= 0 || limit >= unlimitedMemory {
			return 0, false
		}

		return limit, true
	}

	return 0, false
}

// applyMemoryLimit sets Go's soft limit below the container's hard one, so a burst makes
// it collect harder before the kernel kills the agent; GOMEMLIMIT takes precedence.
func applyMemoryLimit(lg *slog.Logger, readFile func(string) ([]byte, error)) {
	if os.Getenv("GOMEMLIMIT") != "" {
		return
	}

	limit, ok := cgroupMemoryLimit(readFile)
	if !ok {
		return
	}

	soft := limit / 4 * softLimitQuarters
	debug.SetMemoryLimit(soft)
	lg.Info("startup.memory_limit", "cgroup_bytes", limit, "soft_bytes", soft)
}
